package option

import "github.com/sagernet/sing/common/json/badoption"

// QuantumVeilOutboundOptions defines the options for QuantumVeil outbound
type QuantumVeilOutboundOptions struct {
	DialerOptions
	ServerOptions
	UUID              string                      `json:"uuid"`
	Password          string                      `json:"password,omitempty"`
	Transport         string                      `json:"transport,omitempty"`          // 主传输模式: tcp_tls, quic, websocket, kcp
	TransportModes    badoption.Listable[string]  `json:"transport_modes,omitempty"`    // 启用的传输模式列表（可多选）
	TransportFallback bool                        `json:"transport_fallback,omitempty"` // Enable fallback to other transport modes
	PostQuantum       bool                        `json:"post_quantum,omitempty"`       // Enable post-quantum cryptography
	Network           NetworkList                 `json:"network,omitempty"`
	Gaming            *QuantumVeilGamingOptions   `json:"gaming,omitempty"`
	Obfuscation       *QuantumVeilObfuscation     `json:"obfuscation,omitempty"`
	OutboundTLSOptionsContainer
}

// QuantumVeilGamingOptions defines gaming optimization options
type QuantumVeilGamingOptions struct {
	Enabled       bool                   `json:"enabled,omitempty"`
	FECRedundancy float64                `json:"fec_redundancy,omitempty"` // 0.1 - 0.3
	GamePorts     badoption.Listable[int] `json:"game_ports,omitempty"`
}

// QuantumVeilObfuscation defines traffic obfuscation options
type QuantumVeilObfuscation struct {
	TrafficShaping bool    `json:"traffic_shaping,omitempty"`
	DecoyTraffic   float64 `json:"decoy_traffic,omitempty"` // 0.0 - 0.1
	DynamicPath    bool    `json:"dynamic_path,omitempty"`
	PathPattern    string  `json:"path_pattern,omitempty"` // cdn, api, static, random
}

// QuantumVeilInboundOptions defines the options for QuantumVeil inbound (server)
type QuantumVeilInboundOptions struct {
	ListenOptions
	Users       []QuantumVeilUser           `json:"users,omitempty"`
	PostQuantum bool                        `json:"post_quantum,omitempty"`
	Gaming      *QuantumVeilGamingOptions   `json:"gaming,omitempty"`
	Obfuscation *QuantumVeilObfuscation     `json:"obfuscation,omitempty"`
	InboundTLSOptionsContainer
}

// QuantumVeilUser defines a user for QuantumVeil authentication
type QuantumVeilUser struct {
	Name     string `json:"name,omitempty"`
	UUID     string `json:"uuid"`
	Password string `json:"password,omitempty"`
}
