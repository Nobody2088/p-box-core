//go:build !with_utls

package tls

// IsRealityConfig 检测 TLS 配置是否为 Reality 协议
// 当 uTLS 未编译时，Reality 不可用，始终返回 false
func IsRealityConfig(config Config) bool {
	return false
}
