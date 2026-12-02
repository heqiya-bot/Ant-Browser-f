package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"ant-chrome/backend/internal/config"
)

// 第一层分组优选：把「一个第一层」换成「一组第一层」，由 Xray 自己的
// observatory（探活）+ balancer（leastPing）在每个成员上跑「第一层→第二层」的
// 完整链路，天然包含两段延迟之和；探活失败/超时的成员被自动剔除。
// 注意：分组模式不设 fallbackTag——全组不可用时宁可失败，也不回落到 direct（否则会泄露本机真实 IP）。
const (
	chainGroupProbeURL      = "http://cp.cloudflare.com/generate_204"
	chainGroupProbeInterval = "30s"
	// chainGroupMinNodes 分组模式至少要有一个成员；只有一个成员时等价于固定第一层，
	// 但仍走 balancer，后续分组扩容无需改配置。
	chainGroupMinNodes = 1
)

type chainGroupNode struct {
	ProxyID   string
	ProxyName string
	Outbound  map[string]interface{}
}

// chainGroupEnabled 链式配置是否启用了第一层分组优选。
func chainGroupEnabled(cfg *chainSocks5Config) bool {
	return cfg != nil && strings.TrimSpace(cfg.Group) != ""
}

// resolveChainGroupNodes 取出与 cfg.Group 同名的代理池节点，排除链式记录自身、
// 直连条目与其它链式记录（链式不能嵌套）。
func resolveChainGroupNodes(cfg *chainSocks5Config, proxies []config.BrowserProxy, selfProxyID string) []chainGroupNode {
	if !chainGroupEnabled(cfg) {
		return nil
	}
	group := strings.TrimSpace(cfg.Group)
	nodes := make([]chainGroupNode, 0, len(proxies))
	for _, item := range proxies {
		if selfProxyID != "" && strings.TrimSpace(item.ProxyId) == selfProxyID {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(item.GroupName), group) {
			continue
		}
		src := strings.TrimSpace(item.ProxyConfig)
		if src == "" || strings.EqualFold(src, "direct://") || IsChainSocks5Proxy(src) {
			continue
		}
		outbound, err := chainGroupNodeOutbound(src)
		if err != nil || outbound == nil {
			continue
		}
		nodes = append(nodes, chainGroupNode{
			ProxyID:   item.ProxyId,
			ProxyName: item.ProxyName,
			Outbound:  outbound,
		})
	}
	return nodes
}

// chainGroupNodeOutbound 把代理池节点转成第一层 outbound。
func chainGroupNodeOutbound(src string) (map[string]interface{}, error) {
	raw := strings.TrimSpace(src)
	if raw == "" {
		return nil, fmt.Errorf("节点配置为空")
	}
	// socks5/http/https 这类标准 URL：ParseProxyNode 只回原文，需要自己转 outbound。
	if hop, ok := chainGroupStandardHop(raw); ok {
		return chainSocks5Outbound(hop, "", ""), nil
	}
	standard, outbound, err := ParseProxyNode(raw)
	if err != nil {
		return nil, err
	}
	if outbound != nil {
		return outbound, nil
	}
	if hop, ok := chainGroupStandardHop(standard); ok {
		return chainSocks5Outbound(hop, "", ""), nil
	}
	return nil, fmt.Errorf("不支持的节点配置")
}

func chainGroupStandardHop(raw string) (chainSocks5Hop, bool) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed == nil {
		return chainSocks5Hop{}, false
	}
	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	if scheme == "socks5h" {
		scheme = "socks5"
	}
	if scheme != "socks5" && scheme != "http" && scheme != "https" {
		return chainSocks5Hop{}, false
	}
	server := strings.TrimSpace(parsed.Hostname())
	port, portErr := strconv.Atoi(strings.TrimSpace(parsed.Port()))
	if server == "" || portErr != nil || port < 1 || port > 65535 {
		return chainSocks5Hop{}, false
	}
	hop := chainSocks5Hop{
		Protocol: scheme,
		Server:   server,
		Port:     port,
		TLS:      scheme == "https",
	}
	if parsed.User != nil {
		hop.Username = parsed.User.Username()
		hop.Password, _ = parsed.User.Password()
	}
	return hop, true
}

// buildChainGroupPlan 生成 N 组「第一层成员 + 落地出口」以及配套的 balancer / observatory。
// chainGroupWarmupTimeout 分组模式桥接启动后等待第一个可用成员的时限。
// 没有预热时，leastPing 在观测数据为空的那一刻没有候选，请求会直接失败（"no available outbound"），
// 表现为启动后头一两秒的测速/检测报 general SOCKS server failure。
const (
	chainGroupWarmupTimeout = 6 * time.Second
	chainGroupWarmupStep    = 300 * time.Millisecond
)

// warmupChainGroup 反复通过桥接做一次 SOCKS5 握手，直到成功或超时。
// 返回 true 表示至少有一次握手成功（balancer 已有可用成员）。
func warmupChainGroup(ctx context.Context, socksURL string) bool {
	addr := strings.TrimPrefix(strings.TrimPrefix(socksURL, "socks5h://"), "socks5://")
	if addr == "" {
		return false
	}
	deadline := time.Now().Add(chainGroupWarmupTimeout)
	for {
		if ctx != nil && ctx.Err() != nil {
			return false
		}
		if probeSocksConnect(addr, "cp.cloudflare.com:80", 3*time.Second) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-time.After(chainGroupWarmupStep):
		case <-ctxDone(ctx):
			return false
		}
	}
}

func ctxDone(ctx context.Context) <-chan struct{} {
	if ctx == nil {
		return nil
	}
	return ctx.Done()
}

// probeSocksConnect 做一次最小 SOCKS5 CONNECT 握手（无认证），只判通断。
func probeSocksConnect(proxyAddr, target string, timeout time.Duration) bool {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return false
	}
	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[0] != 0x05 || reply[1] != 0x00 {
		return false
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, []byte(host)...)
	req = append(req, byte(port>>8), byte(port&0xff))
	if _, err := conn.Write(req); err != nil {
		return false
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return false
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		return false
	}
	return true
}

func buildChainGroupPlan(cfg *chainSocks5Config, nodes []chainGroupNode) ([]interface{}, map[string]interface{}, map[string]interface{}) {
	outbounds := make([]interface{}, 0, len(nodes)*2)
	selectors := make([]string, 0, len(nodes))
	for i := range nodes {
		index := i + 1
		firstTag := fmt.Sprintf("first-hop-%02d", index)
		landingTag := fmt.Sprintf("landing-via-%02d", index)

		first := map[string]interface{}{}
		for k, v := range nodes[i].Outbound {
			first[k] = v
		}
		first["tag"] = firstTag
		outbounds = append(outbounds, first)

		outbounds = append(outbounds, chainSocks5Outbound(cfg.Second, landingTag, firstTag))
		selectors = append(selectors, landingTag)
	}

	routing := map[string]interface{}{
		"rules": []interface{}{
			map[string]interface{}{
				"type":        "field",
				"inboundTag":  []string{"socks-in"},
				"balancerTag": "relay",
			},
		},
		"balancers": []interface{}{
			map[string]interface{}{
				"tag":      "relay",
				"selector": selectors,
				"strategy": map[string]interface{}{"type": "leastPing"},
			},
		},
	}
	observatory := map[string]interface{}{
		"subjectSelector":   selectors,
		"probeUrl":          chainGroupProbeURL,
		"probeInterval":     chainGroupProbeInterval,
		"enableConcurrency": true,
	}
	return outbounds, routing, observatory
}
