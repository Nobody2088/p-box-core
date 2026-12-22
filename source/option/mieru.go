package option

// MieruOutboundOptions Mieru 出站配置选项
// Mieru 是一个加密代理协议
// 参考: https://github.com/enfein/mieru
type MieruOutboundOptions struct {
	DialerOptions
	ServerOptions
	Username      string `json:"username"`
	Password      string `json:"password"`
	Transport     string `json:"transport,omitempty"`      // TCP or UDP
	PortRange     string `json:"port_range,omitempty"`     // e.g. "20000-30000"
	Multiplexing  string `json:"multiplexing,omitempty"`   // MULTIPLEXING_OFF, MULTIPLEXING_LOW, MULTIPLEXING_MIDDLE, MULTIPLEXING_HIGH
	HandshakeMode string `json:"handshake_mode,omitempty"` // HANDSHAKE_MODE_1RTT, HANDSHAKE_MODE_0RTT
	UDP           bool   `json:"udp,omitempty"`
}
