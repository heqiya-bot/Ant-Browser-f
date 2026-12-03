package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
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

// chainGroupMaxMembers 分组模式的候选上限，只作为超大分组的防爆保护。
// 66 个成员的组完全放得下，不需要裁；真正需要收缩的是几百个节点的订阅。
// 超过上限时按时间片轮换窗口，保证每个成员迟早都会被 observatory 实测到，
// 不会出现「排在后面就永远不被测」的饥饿。
const chainGroupMaxMembers = 96

// chainGroupRotateBucket 轮换窗口的时间片长度：每次重建桥接按当前时间片平移一次窗口。
const chainGroupRotateBucket = 30 * time.Minute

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

// selectChainGroupNodes 在 resolveChainGroupNodes 的基础上做两件事：
//  1. 剔除「最近一次单节点测速明确失败」的成员 —— 但那必须是少数派；
//     如果全组都失败，说明是本机断网/订阅源不可达，此时一个都不动。
//  2. 把候选数量压到 chainGroupMaxMembers，按延迟从低到高保留头部。
func selectChainGroupNodes(cfg *chainSocks5Config, proxies []config.BrowserProxy, selfProxyID string) chainGroupSelection {
	all := resolveChainGroupNodes(cfg, proxies, selfProxyID)
	sel := chainGroupSelection{Total: len(all)}
	if len(all) == 0 {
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
		sel.Nodes = capChainGroupNodes(all, chainGroupMaxMembers, &sel)
		return sel
	}

	kept := make([]chainGroupNode, 0, len(all))
	for _, node := range all {
		if bad(node) {
			sel.DroppedBad++
			continue
		}
		kept = append(kept, node)
	}
	sel.Nodes = capChainGroupNodes(kept, chainGroupMaxMembers, &sel)
	return sel
}

// capChainGroupNodes 按「有延迟的优先且延迟升序 → 未测过的 → 其余」排序后截断。
func capChainGroupNodes(nodes []chainGroupNode, limit int, sel *chainGroupSelection) []chainGroupNode {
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
	if limit > 0 && len(sorted) > limit {
		if sel != nil {
			sel.Trimmed = len(sorted) - limit
		}
		sorted = rotateChainGroupWindow(sorted, limit, rotationBucket())
	}
	return sorted
}

// rotationBucket 当前时间片序号，用于把被裁掉的成员轮换回来。
func rotationBucket() int64 {
	return time.Now().Unix() / int64(chainGroupRotateBucket/time.Second)
}

// rotateChainGroupWindow 从已排序的候选里取 limit 个，起点按时间片平移并环绕。
// 这样被裁掉的成员下一轮会回到窗口里，不会因为「上次没排进前 N」就永远失去被探活的机会。
func rotateChainGroupWindow(nodes []chainGroupNode, limit int, bucket int64) []chainGroupNode {
	total := len(nodes)
	if limit <= 0 || total <= limit {
		return nodes
	}
	offset := 0
	if bucket != 0 {
		offset = int((bucket * int64(limit)) % int64(total))
	}
	if offset < 0 {
		offset = 0
	}
	window := make([]chainGroupNode, 0, limit)
	window = append(window, nodes[offset:]...)
	if len(window) < limit {
		window = append(window, nodes[:limit-len(window)]...)
	}
	return window[:limit]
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
