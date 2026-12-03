package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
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
	// LatencyMs / LastTestOk / LastTestedAt 来自代理池最近一次单节点测速，用于候选裁剪。
	LatencyMs    int64
	LastTestOk   bool
	LastTestedAt string
}

// chainGroupMaxMembers 分组模式的候选上限：按延迟升序只保留最低的 50 个。
// 50 是「够用但不臃肿」的经验值——观测队列、配置体积、探活压力都在可控范围。
const chainGroupMaxMembers = 50

// chainGroupMinKeep 可用成员下限：低于这个数量就不再做任何剔除/截断。
// 25 个以内全量参与，避免把组削到只剩几个节点后，一出问题就整组不可用。
const chainGroupMinKeep = 25

// chainGroupHealthWindow 只采信最近这段时间内的单节点测速结果；更早的结果视为未知，
// 避免拿几天前断网时的失败记录把好节点永久判死。
const chainGroupHealthWindow = 6 * time.Hour

// chainGroupSelection 是一次分组裁剪的结果与统计，便于写日志。
type chainGroupSelection struct {
	Nodes        []chainGroupNode
	Total        int  // 组内可用成员总数（转换成功、排除链式/直连之后）
	DroppedBad   int  // 因最近测速失败被剔除
	DroppedStale int  // 因节点已不在订阅源被剔除
	Trimmed      int  // 因超出候选上限被裁掉
	AllFailed    bool // 组内全员测速失败：按「本机断网」处理，不做任何剔除
}

// selectChainGroupNodes 在 resolveChainGroupNodes 的基础上做裁剪，规则按顺序：
//  1. 组内可用成员 ≤ chainGroupMinKeep（25）个：一个都不动，全量参与。
//  2. 剔除「最近一次单节点测速明确失败」的成员；但如果全组都失败，视为本机断网，不剔除。
//  3. 剔除后如果不足 25 个，则放弃剔除（宁可多带几个坏节点，也不能把候选打到 25 以下）。
//  4. 仍超过 50 个时，按延迟从低到高只保留前 50 个。
func selectChainGroupNodes(cfg *chainSocks5Config, proxies []config.BrowserProxy, selfProxyID string) chainGroupSelection {
	all := resolveChainGroupNodes(cfg, proxies, selfProxyID)
	sel := chainGroupSelection{Total: len(all)}
	if len(all) == 0 {
		return sel
	}
	// 25 个以内：不剔除、不截断。
	if len(all) <= chainGroupMinKeep {
		sel.Nodes = all
		return sel
	}

	now := time.Now()
	bad := func(node chainGroupNode) bool {
		if strings.TrimSpace(node.LastTestedAt) == "" || node.LatencyMs > 0 || node.LastTestOk {
			return false
		}
		testedAt, err := parseChainGroupTime(node.LastTestedAt)
		if err != nil {
			return false // 时间解析不出来就当未知，不误杀
		}
		return now.Sub(testedAt) <= chainGroupHealthWindow
	}

	failed := 0
	for _, node := range all {
		if bad(node) {
			failed++
		}
	}
	// 全员失败 = 断网，不做剔除（否则一次网络故障就会把整组清空）。
	if failed == 0 || failed == len(all) {
		sel.AllFailed = failed == len(all)
		sel.Nodes = capChainGroupNodes(all, &sel)
		return sel
	}

	kept := make([]chainGroupNode, 0, len(all))
	for _, node := range all {
		if bad(node) {
			continue
		}
		kept = append(kept, node)
	}
	// 剔除后跌破下限：整轮放弃剔除，保留原样。
	if len(kept) < chainGroupMinKeep {
		sel.Nodes = capChainGroupNodes(all, &sel)
		return sel
	}
	sel.DroppedBad = failed
	sel.Nodes = capChainGroupNodes(kept, &sel)
	return sel
}

// capChainGroupNodes 按「有延迟的优先且延迟升序 → 未测过的 → 其余」排序，
// 超过 chainGroupMaxMembers 时只保留延迟最低的前 50 个。
func capChainGroupNodes(nodes []chainGroupNode, sel *chainGroupSelection) []chainGroupNode {
	rank := func(node chainGroupNode) int {
		switch {
		case node.LatencyMs > 0 && node.LastTestOk:
			return 0
		case strings.TrimSpace(node.LastTestedAt) == "":
			return 1
		default:
			return 2
		}
	}
	sorted := make([]chainGroupNode, len(nodes))
	copy(sorted, nodes)
	sort.SliceStable(sorted, func(i, j int) bool {
		ri, rj := rank(sorted[i]), rank(sorted[j])
		if ri != rj {
			return ri < rj
		}
		if ri == 0 && sorted[i].LatencyMs != sorted[j].LatencyMs {
			return sorted[i].LatencyMs < sorted[j].LatencyMs
		}
		return false
	})
	if len(sorted) > chainGroupMaxMembers {
		if sel != nil {
			sel.Trimmed = len(sorted) - chainGroupMaxMembers
		}
		sorted = sorted[:chainGroupMaxMembers]
	}
	return sorted
}

func parseChainGroupTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, fmt.Errorf("空时间")
	}
	layouts := []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05", "2006-01-02T15:04:05"}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("无法解析时间: %s", raw)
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
			ProxyID:      item.ProxyId,
			ProxyName:    item.ProxyName,
			Outbound:     outbound,
			LatencyMs:    item.LastLatencyMs,
			LastTestOk:   item.LastTestOk,
			LastTestedAt: item.LastTestedAt,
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

// warmupChainGroup 通过桥接真实发起一次 HTTP 探测，直到拿到 204/200 或超时。
// 只做 SOCKS5 握手没有意义：xray 的 socks 入站在上游拨号完成之前就回了成功应答，
// 而 balancer 尚未拿到观测数据时请求会落到首位 outbound（现为 block），
// 因此必须用真实 HTTP 响应来判定「观测数据 + 落地链路」都已就绪。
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
		if chainGroupReachable(addr) {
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

// chainGroupReachable 经桥接请求一次探测地址，返回状态码是否正常。
func chainGroupReachable(socksAddr string) bool {
	client, err := buildSocks5HTTPClient(socksAddr, 2500*time.Millisecond)
	if err != nil {
		return false
	}
	defer client.CloseIdleConnections()
	resp, err := client.Get(chainGroupProbeURL)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	return resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK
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

	// Xray 在 balancer 还没有任何观测数据时会退回「第一个 outbound」。
	// 之前第一个 outbound 是 first-hop-01，于是冷启动的头一两秒会直接以成员节点出口（漏真实落地）。
	// 这里把 block 放到首位：未就绪时连接直接被拒，由上层预热重试兜住，绝不泄露成员 IP。
	outbounds = append([]interface{}{
		map[string]interface{}{
			"protocol": "block",
			"tag":      "chain-cold-block",
		},
	}, outbounds...)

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
