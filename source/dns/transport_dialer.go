package dns

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// 🔥 P-Box 魔改: 保护 DNS 连接的 dialer 包装器
// 该 dialer 会在 DialContext/ListenPacket 时自动添加保护标记
// 使得 Failover 切换节点时不会中断 DNS 连接
type protectedDialer struct {
	N.Dialer
}

func newProtectedDialer(d N.Dialer) N.Dialer {
	return &protectedDialer{Dialer: d}
}

func (d *protectedDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	// 🔥 添加保护标记，让 Failover 知道这是 DNS 连接
	ctx = interrupt.ContextWithIsProtectedConnection(ctx)
	return d.Dialer.DialContext(ctx, network, destination)
}

func (d *protectedDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	// 🔥 添加保护标记，让 Failover 知道这是 DNS 连接
	ctx = interrupt.ContextWithIsProtectedConnection(ctx)
	return d.Dialer.ListenPacket(ctx, destination)
}

func (d *protectedDialer) Upstream() any {
	return d.Dialer
}

func NewLocalDialer(ctx context.Context, options option.LocalDNSServerOptions) (N.Dialer, error) {
	return dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		DirectResolver: true,
	})
}

func NewRemoteDialer(ctx context.Context, options option.RemoteDNSServerOptions) (N.Dialer, error) {
	transportDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		RemoteIsDomain: options.ServerIsDomain(),
		DirectResolver: true,
	})
	if err != nil {
		return nil, err
	}
	// 🔥 P-Box 魔改: 包装 dialer，让 DNS 连接受保护
	// 这样 Failover 切换节点时不会中断 DNS 连接
	return newProtectedDialer(transportDialer), nil
}
