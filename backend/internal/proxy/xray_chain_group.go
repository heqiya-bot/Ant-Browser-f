package proxy

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"ant-chrome/backend/internal/config"
)

// 第一层分组优选：把「一个第一层」换成「一组第一层」，由 Xray 自己的
// observatory（探活）+ balancer（leastPing）在每个成员上跑「第一层→第二层」的
// 完整链路，天然包含两段延迟之和；探活失败/超时的成员被自动剔除，全挂时回落到 direct。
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
				"tag":         "relay",
				"selector":    selectors,
				"strategy":    map[string]interface{}{"type": "leastPing"},
				"fallbackTag": "direct",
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
