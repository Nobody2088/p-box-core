package option

import "github.com/sagernet/sing/common/json/badoption"

type SelectorOutboundOptions struct {
	Outbounds                 []string `json:"outbounds" reference:"outbound"`
	Default                   string   `json:"default,omitempty" reference:"outbound"`
	InterruptExistConnections bool     `json:"interrupt_exist_connections,omitempty"`
}

type URLTestOutboundOptions struct {
	Outbounds                 []string           `json:"outbounds" reference:"outbound"`
	URL                       string             `json:"url,omitempty"`
	Interval                  badoption.Duration `json:"interval,omitempty"`
	Tolerance                 uint16             `json:"tolerance,omitempty"`
	IdleTimeout               badoption.Duration `json:"idle_timeout,omitempty"`
	InterruptExistConnections bool               `json:"interrupt_exist_connections,omitempty"`
}

// 🔥 P-Box 魔改: Failover 故障转移出站配置（基于真实连接检测）
type FailoverOutboundOptions struct {
	Outbounds                 []string           `json:"outbounds"`
	MaxFailures               int                `json:"max_failures,omitempty"`
	RecoveryInterval          badoption.Duration `json:"recovery_interval,omitempty"`
	RecoveryURL               string             `json:"recovery_url,omitempty"`
	ConnectTimeout            badoption.Duration `json:"connect_timeout,omitempty"` // 🔥 P-Box: 连接超时时间
	// 🔥 P-Box(P1): 在用节点主动健康检查——治「连上但黑洞/超高延迟(>5s)不触发被动切换」。
	//   health_url 空 或 health_interval<=0 时【不启用】主动健康检查，完全保持原被动切换行为（零回归）。
	HealthURL      string             `json:"health_url,omitempty"`
	HealthInterval badoption.Duration `json:"health_interval,omitempty"`
	InterruptExistConnections bool `json:"interrupt_exist_connections,omitempty"`
	// 🔥 P-Box: Webhook 通知配置（节点切换时通知 P-Box 后端）
	NodeSwitchWebhook     string `json:"node_switch_webhook,omitempty"`
	AllNodesFailedWebhook string `json:"all_nodes_failed_webhook,omitempty"`
	// 🔥 P-Box 修复(自愈链 401): 后端内部回调独立于用户登录态的共享 secret，
	// 以 X-PBox-Internal-Token 头出示；为空则不带头（兼容旧后端）。
	WebhookToken string `json:"webhook_token,omitempty"`
}

type LoadBalanceOutboundOptions struct {
	Outbounds                 []string           `json:"outbounds"`
	Strategy                  string             `json:"strategy,omitempty"`
	ConcurrentCount           int                `json:"concurrent_count,omitempty"`
	BandwidthWindow           badoption.Duration `json:"bandwidth_window,omitempty"`
	HealthCheck               bool               `json:"health_check,omitempty"`
	HealthURL                 string             `json:"health_url,omitempty"`
	HealthInterval            badoption.Duration `json:"health_interval,omitempty"`
	MaxFailures               int                `json:"max_failures,omitempty"`
	RecoveryInterval          badoption.Duration `json:"recovery_interval,omitempty"`
	InterruptExistConnections bool               `json:"interrupt_exist_connections,omitempty"`
}
