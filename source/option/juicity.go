package option

// JuicityOutboundOptions Juicity 出站配置选项
// Juicity 是基于 QUIC 的代理协议
// 参考: https://github.com/juicity/juicity
type JuicityOutboundOptions struct {
	DialerOptions
	ServerOptions
	UUID                 string             `json:"uuid"`
	Password             string             `json:"password"`
	CongestionControl    string             `json:"congestion_control,omitempty"`    // bbr, cubic, new_reno
	PinnedCertchainSha256 string            `json:"pinned_certchain_sha256,omitempty"`
	TLS                  *OutboundTLSOptions `json:"tls,omitempty"`
}
