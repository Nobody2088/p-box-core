package option

type RedirectInboundOptions struct {
	ListenOptions
}

type TProxyInboundOptions struct {
	ListenOptions
	Network      NetworkList    `json:"network,omitempty"`
	UDPMapping   UDPNATBehavior `json:"udp_mapping,omitempty"`
	UDPFiltering UDPNATBehavior `json:"udp_filtering,omitempty"`
	UDPNATMax    uint32         `json:"udp_nat_max,omitempty"`
	// AutoIPTables 自动设置 iptables 规则，退出时自动清理
	AutoIPTables  bool     `json:"auto_iptables,omitempty"`
	InterfaceName string   `json:"interface_name,omitempty"`
	Bypass        []string `json:"bypass,omitempty"`
	DNSRedirect   bool     `json:"dns_redirect,omitempty"`
	DNSPort       uint16   `json:"dns_port,omitempty"`
	// 🔥 P-Box 修复(字段遮蔽): 这里原本另外声明了 `RoutingMark uint32`。Go 的 JSON 解码
	// 优先匹配浅层字段，于是它把嵌入的 ListenOptions.RoutingMark（用于给监听 socket 设
	// SO_MARK）整个遮蔽掉 —— 即使不开 auto_iptables，监听标记也永远是 0，属于对上游的
	// 静默回归；而且 ListenOptions 用的 FwMark 类型支持 "0x162" 这种字符串写法，uint32
	// 不支持，用户按文档写字符串反而解析失败。现统一使用 ListenOptions.RoutingMark。
}
