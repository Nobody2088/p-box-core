//go:build with_utls

package tls

// IsRealityConfig 检测 TLS 配置是否为 Reality 协议
// 用于 xhttp/splithttp 传输的 auto 模式自动选择
// xray-core 在 Reality + auto 模式时使用 stream-one 模式
func IsRealityConfig(config Config) bool {
	if config == nil {
		return false
	}
	_, isReality := config.(*RealityClientConfig)
	return isReality
}
