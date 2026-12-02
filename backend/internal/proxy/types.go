package proxy

import (
	"os/exec"
	"sync"
	"time"
)

// XrayBridge Xray 桥接进程
type XrayBridge struct {
	NodeKey    string
	Port       int
	Cmd        *exec.Cmd
	Pid        int
	Running    bool
	LastError  string
	RefCount   int
	LastUsedAt time.Time
	Stopping   bool
	Restarting bool
	Outbounds  []interface{}
	// Routing 完整 routing 段（rules + balancers）；旧路径只有 rules，见 buildRuntimeConfigWithRoute。
	Routing map[string]interface{}
	// Observatory 顶层 observatory 段，仅「第一层分组优选」这类链路会用到。
	Observatory map[string]interface{}
	DNSServers  string
	ExitDone   chan struct{}
	ExitErr    error
	exitMu     sync.Mutex
	waitOnce   sync.Once
}

// ProxyResult 代理解析结果
type ProxyResult struct {
	StandardProxy string                 // 标准代理 URL (http/socks5)
	Outbound      map[string]interface{} // Xray outbound 配置
}
