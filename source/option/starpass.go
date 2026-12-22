package option

type StarPassOutboundOptions struct {
	DialerOptions
	ServerOptions
	UUID      string            `json:"uuid"`
	Flow      string            `json:"flow,omitempty"`
	Network   NetworkList       `json:"network,omitempty"`
	Mux       bool              `json:"mux,omitempty"`
	ZKAuth    bool              `json:"zkauth,omitempty"`
	Chameleon *ChameleonOptions `json:"chameleon,omitempty"`
	OutboundTLSOptionsContainer
}

// ChameleonOptions Chameleon 多目标动态伪装配置
type ChameleonOptions struct {
	Enabled         bool     `json:"enabled,omitempty"`
	Targets         []string `json:"targets,omitempty"`          // 多伪装目标域名列表
	Dynamic         bool     `json:"dynamic,omitempty"`          // 动态切换目标
	BehaviorProfile string   `json:"behavior_profile,omitempty"` // 行为模拟: chrome, firefox, safari, edge, random
	TimingJitter    bool     `json:"timing_jitter,omitempty"`    // 时序抖动
	MinJitterMs     int      `json:"min_jitter_ms,omitempty"`    // 最小延迟毫秒
	MaxJitterMs     int      `json:"max_jitter_ms,omitempty"`    // 最大延迟毫秒
}

type StarPassInboundOptions struct {
	ListenOptions
	Users  []StarPassUser `json:"users,omitempty"`
	Flow   string         `json:"flow,omitempty"`
	Mux    bool           `json:"mux,omitempty"`
	ZKAuth bool           `json:"zkauth,omitempty"`
	InboundTLSOptionsContainer
}

type StarPassUser struct {
	UUID     string `json:"uuid"`
	Name     string `json:"name,omitempty"`
	Password string `json:"password,omitempty"`
}
