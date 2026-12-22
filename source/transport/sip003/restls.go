package sip003

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func init() {
	RegisterPlugin("restls", newRestls)
}

// 🔥 P-Box 修复(假实现): 这里原本注册了一个「Restls」插件，但它的 DialContext 只是一个
// InsecureSkipVerify 的普通 TLS 连接 —— password 被解析后从未参与握手，version-hint
// 只用来钉 TLS 版本。Restls 服务端只接受其定制握手，这样连过去必然被当作非法客户端；
// 更糟的是在【不校验证书】的前提下把 Shadowsocks 载荷发了出去。
//
// 与其让用户以为「已支持 restls」然后静默连不通，不如在创建阶段就明确报错。
// 接入真正的 Restls 握手后再恢复实现（原骨架见 git 历史）。
func newRestls(ctx context.Context, pluginOpts Args, router adapter.Router, dialer N.Dialer, serverAddr M.Socksaddr) (Plugin, error) {
	return nil, E.New("restls plugin is not implemented")
}
