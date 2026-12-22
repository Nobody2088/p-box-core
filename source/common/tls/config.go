package tls

import (
	"crypto/tls"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
	aTLS "github.com/sagernet/sing/common/tls"
)

type (
	Config                 = aTLS.Config
	ConfigCompat           = aTLS.ConfigCompat
	ServerConfig           = aTLS.ServerConfig
	ServerConfigCompat     = aTLS.ServerConfigCompat
	WithSessionIDGenerator = aTLS.WithSessionIDGenerator
	Conn                   = aTLS.Conn

	STDConfig       = tls.Config
	STDConn         = tls.Conn
	ConnectionState = tls.ConnectionState
	CurveID         = tls.CurveID
)

func ParseTLSVersion(version string) (uint16, error) {
	switch version {
	case "1.0":
		return tls.VersionTLS10, nil
	case "1.1":
		return tls.VersionTLS11, nil
	case "1.2":
		return tls.VersionTLS12, nil
	case "1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, E.New("unknown tls version:", version)
	}
}

// ParseCurvePreferences 解析椭圆曲线偏好
// 支持的曲线:
//   - x25519: X25519 曲线 (推荐)
//   - x25519mlkem768: X25519 + ML-KEM-768 混合 Post-Quantum 密钥交换 (Go 1.24+)
//   - curvep256: P-256 曲线
//   - curvep384: P-384 曲线
//   - curvep521: P-521 曲线
//
// Xray-core 兼容别名:
//   - mlkem768x25519, mlkem768x25519plus -> x25519mlkem768
func ParseCurvePreferences(curveNames []string) ([]tls.CurveID, error) {
	curveMap := map[string]tls.CurveID{
		"curvep256": tls.CurveP256,
		"curvep384": tls.CurveP384,
		"curvep521": tls.CurveP521,
		"x25519":    tls.X25519,
		// Post-Quantum 混合密钥交换 (Go 1.24+)
		// X25519MLKEM768 是 X25519 和 ML-KEM-768 的混合方案
		// 提供抗量子计算攻击的前向安全性
		"x25519mlkem768": tls.X25519MLKEM768,
		// Xray-core 兼容别名
		"mlkem768x25519":     tls.X25519MLKEM768,
		"mlkem768x25519plus": tls.X25519MLKEM768,
	}

	var curveIDs []tls.CurveID
	for _, name := range curveNames {
		normalizedName := strings.ToLower(strings.TrimSpace(name))
		if curveID, ok := curveMap[normalizedName]; ok {
			curveIDs = append(curveIDs, curveID)
		} else {
			return nil, E.New("unknown curve: ", name, ". Supported curves: x25519, x25519mlkem768, curvep256, curvep384, curvep521")
		}
	}
	return curveIDs, nil
}
