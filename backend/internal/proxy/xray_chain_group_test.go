package proxy

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"ant-chrome/backend/internal/config"
)

func TestResolveChainGroupNodesFiltersGroup(t *testing.T) {
	cfg := &chainSocks5Config{
		Group:  "10.10.10.254",
		First:  chainSocks5Hop{Protocol: "socks5", Server: "127.0.0.1", Port: 10809},
		Second: chainSocks5Hop{Protocol: "socks5", Server: "203.21.72.41", Port: 9463},
	}
	proxies := []config.BrowserProxy{
		{ProxyId: "p1", ProxyName: "hk-1", GroupName: "10.10.10.254", ProxyConfig: "socks5://1.1.1.1:1080"},
		{ProxyId: "p2", ProxyName: "hk-2", GroupName: "10.10.10.254", ProxyConfig: "http://user:pass@2.2.2.2:8080"},
		{ProxyId: "p3", ProxyName: "hk-3", GroupName: "10.10.10.254", ProxyConfig: "- {name: hk-3, type: vmess, server: 3.3.3.3, port: 443, uuid: 11111111-1111-1111-1111-111111111111, cipher: auto, alterId: 0, network: ws}"},
		{ProxyId: "other", ProxyName: "us-1", GroupName: "other", ProxyConfig: "socks5://4.4.4.4:1080"},
		{ProxyId: "direct", ProxyName: "直连", ProxyConfig: "direct://"},
		{ProxyId: "chain", ProxyName: "链式", GroupName: "10.10.10.254", ProxyConfig: chainSocks5Prefix + "%7B%7D"},
	}
	nodes := resolveChainGroupNodes(cfg, proxies, "chain")
	if len(nodes) != 3 {
		t.Fatalf("期望 3 个分组节点，实际 %d", len(nodes))
	}
	for _, node := range nodes {
		if node.ProxyID == "other" || node.ProxyID == "direct" || node.ProxyID == "chain" {
			t.Fatalf("不应包含节点 %s", node.ProxyID)
		}
	}
}

func TestBuildChainGroupPlanShape(t *testing.T) {
	cfg := &chainSocks5Config{
		Group:  "g",
		First:  chainSocks5Hop{Protocol: "socks5", Server: "127.0.0.1", Port: 10809},
		Second: chainSocks5Hop{Protocol: "socks5", Server: "203.21.72.41", Port: 9463, Username: "u", Password: "p"},
	}
	proxies := []config.BrowserProxy{
		{ProxyId: "a", ProxyName: "a", GroupName: "g", ProxyConfig: "socks5://1.1.1.1:1080"},
		{ProxyId: "b", ProxyName: "b", GroupName: "g", ProxyConfig: "socks5://2.2.2.2:1080"},
	}
	nodes := resolveChainGroupNodes(cfg, proxies, "")
	outbounds, routing, observatory := buildChainGroupPlan(cfg, nodes)

	if len(outbounds) != 4 {
		t.Fatalf("期望 4 个 outbound（2 组），实际 %d", len(outbounds))
	}
	first, ok := outbounds[0].(map[string]interface{})
	if !ok || first["tag"] != "first-hop-01" {
		t.Fatalf("第一个 outbound 应为 first-hop-01: %#v", outbounds[0])
	}
	landing, ok := outbounds[1].(map[string]interface{})
	if !ok || landing["tag"] != "landing-via-01" {
		t.Fatalf("第二个 outbound 应为 landing-via-01: %#v", outbounds[1])
	}
	settings, _ := landing["settings"].(map[string]interface{})
	servers, _ := settings["servers"].([]interface{})
	if len(servers) != 1 {
		t.Fatalf("落地出口 servers 异常: %#v", settings)
	}
	hopSettings := servers[0].(map[string]interface{})
	if hopSettings["address"] != "203.21.72.41" || hopSettings["port"] != 9463 {
		t.Fatalf("落地出口应为第二层代理: %#v", hopSettings)
	}
	proxySettings, _ := landing["proxySettings"].(map[string]interface{})
	if proxySettings["tag"] != "first-hop-01" {
		t.Fatalf("落地出口必须挂在 first-hop-01 上: %#v", proxySettings)
	}

	balancers, _ := routing["balancers"].([]interface{})
	if len(balancers) != 1 {
		t.Fatalf("缺少 balancer: %#v", routing)
	}
	balancer := balancers[0].(map[string]interface{})
	if balancer["tag"] != "relay" {
		t.Fatalf("balancer 定义异常: %#v", balancer)
	}
	if fallback, hasFallback := balancer["fallbackTag"]; hasFallback {
		t.Fatalf("分组模式不能回落 direct，否则会泄露本机真实 IP: %#v", fallback)
	}
	strategy, _ := balancer["strategy"].(map[string]interface{})
	if strategy["type"] != "leastPing" {
		t.Fatalf("策略应为 leastPing: %#v", strategy)
	}
	selector, _ := balancer["selector"].([]string)
	if len(selector) != 2 || selector[0] != "landing-via-01" || selector[1] != "landing-via-02" {
		t.Fatalf("selector 异常: %#v", selector)
	}

	rules, _ := routing["rules"].([]interface{})
	if len(rules) != 1 {
		t.Fatalf("routing.rules 异常: %#v", routing["rules"])
	}
	rule := rules[0].(map[string]interface{})
	if rule["balancerTag"] != "relay" {
		t.Fatalf("路由必须走 balancer: %#v", rule)
	}
	if _, hasOutbound := rule["outboundTag"]; hasOutbound {
		t.Fatalf("分组模式不应再指定 outboundTag: %#v", rule)
	}

	if observatory["probeUrl"] != chainGroupProbeURL {
		t.Fatalf("observatory.probeUrl 异常: %#v", observatory)
	}
	subject, _ := observatory["subjectSelector"].([]string)
	if len(subject) != 2 {
		t.Fatalf("observatory.subjectSelector 异常: %#v", subject)
	}
}

func TestChainGroupStandardHopParsesCredentials(t *testing.T) {
	hop, ok := chainGroupStandardHop("socks5h://user:pass@9.9.9.9:1080")
	if !ok {
		t.Fatal("socks5h URL 应能解析")
	}
	if hop.Protocol != "socks5" || hop.Server != "9.9.9.9" || hop.Port != 1080 {
		t.Fatalf("解析结果异常: %#v", hop)
	}
	if hop.Username != "user" || hop.Password != "pass" {
		t.Fatalf("账号密码解析异常: %#v", hop)
	}

	httpsHop, ok := chainGroupStandardHop("https://example.com:443")
	if !ok || !httpsHop.TLS || httpsHop.Protocol != "https" {
		t.Fatalf("https 节点应带 TLS: %#v", httpsHop)
	}

	if _, ok := chainGroupStandardHop("vmess://abc"); ok {
		t.Fatal("非 http/socks 协议不应被当成标准 hop")
	}
}

func TestParseChainSocks5ConfigReadsFirstGroup(t *testing.T) {
	raw := chainSocks5Prefix + "%7B%22firstGroup%22%3A%22pool-a%22%2C%22first%22%3A%7B%22protocol%22%3A%22socks5%22%2C%22server%22%3A%22127.0.0.1%22%2C%22port%22%3A10809%7D%2C%22second%22%3A%7B%22protocol%22%3A%22socks5%22%2C%22server%22%3A%2210.0.0.1%22%2C%22port%22%3A1080%7D%7D"
	cfg, err := ParseChainSocks5Config(raw)
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if strings.TrimSpace(cfg.Group) != "pool-a" {
		t.Fatalf("firstGroup 未生效: %#v", cfg)
	}
	if !chainGroupEnabled(cfg) {
		t.Fatal("chainGroupEnabled 应为 true")
	}
}

func TestParseChainSocks5ConfigGroupModeWithoutFirstHop(t *testing.T) {
	// 分组模式：只给 firstGroup 和 second，不填固定第一层，应当解析成功。
	payload := `{"firstGroup":"测试组3","second":{"protocol":"socks5","server":"10.0.0.1","port":1080}}`
	raw := chainSocks5Prefix + url.QueryEscape(payload)
	cfg, err := ParseChainSocks5Config(raw)
	if err != nil {
		t.Fatalf("分组模式应允许省略第一层: %v", err)
	}
	if !chainGroupEnabled(cfg) {
		t.Fatal("chainGroupEnabled 应为 true")
	}
	if strings.TrimSpace(cfg.First.Server) != "" {
		t.Fatalf("分组模式不应带入固定第一层: %#v", cfg.First)
	}
}

func TestParseChainSocks5ConfigSingleModeRequiresFirstHop(t *testing.T) {
	// 单节点模式：没有 firstGroup 也没有 first 时应当报错。
	payload := `{"second":{"protocol":"socks5","server":"10.0.0.1","port":1080}}`
	raw := chainSocks5Prefix + url.QueryEscape(payload)
	if _, err := ParseChainSocks5Config(raw); err == nil {
		t.Fatal("缺少固定第一层时应报错")
	}
}

func TestBuildChainGroupPlanSingleMember(t *testing.T) {
	cfg := &chainSocks5Config{
		Group:  "只有一个成员",
		Second: chainSocks5Hop{Protocol: "socks5", Server: "10.0.0.1", Port: 1080},
	}
	nodes := []chainGroupNode{{ProxyID: "p1", ProxyName: "n1", Outbound: map[string]interface{}{"tag": "p1", "protocol": "socks", "settings": map[string]interface{}{}}}}
	outbounds, routing, observatory := buildChainGroupPlan(cfg, nodes)
	if len(outbounds) != 2 {
		t.Fatalf("单成员也应产出 first-hop + landing 两个 outbound，实际 %d", len(outbounds))
	}
	if routing == nil || observatory == nil {
		t.Fatal("单成员也应带 balancer 与 observatory")
	}
}

func chainGroupSelectFixture(n int, failed map[int]bool, testedAt string) []config.BrowserProxy {
	proxies := make([]config.BrowserProxy, 0, n)
	for i := 0; i < n; i++ {
		proxyID := fmt.Sprintf("p%02d", i)
		item := config.BrowserProxy{
			ProxyId:      proxyID,
			ProxyName:    proxyID,
			GroupName:    "g",
			ProxyConfig:  fmt.Sprintf("socks5://10.0.0.%d:1080", i+1),
			LastTestedAt: testedAt,
		}
		if failed != nil && failed[i] {
			item.LastTestOk = false
			item.LastLatencyMs = 0
		} else {
			item.LastTestOk = true
			item.LastLatencyMs = int64(100 + i)
		}
		proxies = append(proxies, item)
	}
	return proxies
}

func TestSelectChainGroupNodesDropsFailedMinority(t *testing.T) {
	cfg := &chainSocks5Config{Group: "g", Second: chainSocks5Hop{Protocol: "socks5", Server: "203.21.72.41", Port: 9463}}
	now := time.Now().Format(time.RFC3339)
	proxies := chainGroupSelectFixture(12, map[int]bool{0: true, 3: true}, now)

	sel := selectChainGroupNodes(cfg, proxies, "")
	if sel.Total != 12 {
		t.Fatalf("Total 应为 12，实际 %d", sel.Total)
	}
	if sel.DroppedBad != 2 || len(sel.Nodes) != 10 {
		t.Fatalf("应剔除 2 个失败成员、保留 10 个，实际 dropped=%d kept=%d", sel.DroppedBad, len(sel.Nodes))
	}
	if sel.AllFailed {
		t.Fatalf("少数派失败不应被判定为全组失败")
	}
	for _, node := range sel.Nodes {
		if node.ProxyID == "p00" || node.ProxyID == "p03" {
			t.Fatalf("失败成员 %s 不应进入候选", node.ProxyID)
		}
	}
}

func TestSelectChainGroupNodesKeepsAllWhenAllFailed(t *testing.T) {
	cfg := &chainSocks5Config{Group: "g", Second: chainSocks5Hop{Protocol: "socks5", Server: "203.21.72.41", Port: 9463}}
	now := time.Now().Format(time.RFC3339)
	all := map[int]bool{}
	for i := 0; i < 6; i++ {
		all[i] = true
	}
	proxies := chainGroupSelectFixture(6, all, now)

	sel := selectChainGroupNodes(cfg, proxies, "")
	if !sel.AllFailed {
		t.Fatalf("全组测速失败应标记 AllFailed（本机断网）")
	}
	if sel.DroppedBad != 0 || len(sel.Nodes) != 6 {
		t.Fatalf("全组失败时一个都不能删，实际 dropped=%d kept=%d", sel.DroppedBad, len(sel.Nodes))
	}
}

func TestSelectChainGroupNodesIgnoresStaleFailures(t *testing.T) {
	cfg := &chainSocks5Config{Group: "g", Second: chainSocks5Hop{Protocol: "socks5", Server: "203.21.72.41", Port: 9463}}
	old := time.Now().Add(-10 * time.Hour).Format(time.RFC3339)
	proxies := chainGroupSelectFixture(5, map[int]bool{0: true, 1: true}, old)

	sel := selectChainGroupNodes(cfg, proxies, "")
	if sel.DroppedBad != 0 || len(sel.Nodes) != 5 {
		t.Fatalf("超过窗口的失败记录不应剔除成员，实际 dropped=%d kept=%d", sel.DroppedBad, len(sel.Nodes))
	}
}

func TestSelectChainGroupNodesCapsMembers(t *testing.T) {
	cfg := &chainSocks5Config{Group: "g", Second: chainSocks5Hop{Protocol: "socks5", Server: "203.21.72.41", Port: 9463}}
	now := time.Now().Format(time.RFC3339)
	total := chainGroupMaxMembers + 24
	proxies := chainGroupSelectFixture(total, nil, now)

	sel := selectChainGroupNodes(cfg, proxies, "")
	if len(sel.Nodes) != chainGroupMaxMembers || sel.Trimmed != 24 {
		t.Fatalf("应裁到 %d 个、trimmed=24，实际 kept=%d trimmed=%d", chainGroupMaxMembers, len(sel.Nodes), sel.Trimmed)
	}
	seen := map[string]bool{}
	for _, node := range sel.Nodes {
		if seen[node.ProxyID] {
			t.Fatalf("窗口内出现重复成员 %s", node.ProxyID)
		}
		seen[node.ProxyID] = true
	}
}

func TestSelectChainGroupNodesKeepsWholeGroupUnderCap(t *testing.T) {
	cfg := &chainSocks5Config{Group: "g", Second: chainSocks5Hop{Protocol: "socks5", Server: "203.21.72.41", Port: 9463}}
	now := time.Now().Format(time.RFC3339)
	// 66 个成员（用户实际的分组规模）必须全部保留，一个都不能被裁。
	proxies := chainGroupSelectFixture(66, nil, now)

	sel := selectChainGroupNodes(cfg, proxies, "")
	if len(sel.Nodes) != 66 || sel.Trimmed != 0 {
		t.Fatalf("66 人的组不应被裁剪，实际 kept=%d trimmed=%d", len(sel.Nodes), sel.Trimmed)
	}
}

func TestRotateChainGroupWindowCoversAllMembers(t *testing.T) {
	nodes := make([]chainGroupNode, 0, 10)
	for i := 0; i < 10; i++ {
		nodes = append(nodes, chainGroupNode{ProxyID: fmt.Sprintf("p%02d", i), LatencyMs: int64(100 + i), LastTestOk: true})
	}
	seen := map[string]bool{}
	for bucket := int64(0); bucket < int64(len(nodes)); bucket++ {
		window := rotateChainGroupWindow(nodes, 4, bucket)
		if len(window) != 4 {
			t.Fatalf("bucket=%d 窗口长度应为 4，实际 %d", bucket, len(window))
		}
		inWindow := map[string]bool{}
		for _, node := range window {
			if inWindow[node.ProxyID] {
				t.Fatalf("bucket=%d 窗口内重复: %s", bucket, node.ProxyID)
			}
			inWindow[node.ProxyID] = true
			seen[node.ProxyID] = true
		}
	}
	if len(seen) != len(nodes) {
		t.Fatalf("轮换若干轮后应覆盖全部 %d 个成员，实际只覆盖 %d 个", len(nodes), len(seen))
	}
}
