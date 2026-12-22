package juicity

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/juicity"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	singTLS "github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var initDirectOnce sync.Once

// RegisterOutbound 注册 Juicity 出站
func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.JuicityOutboundOptions](registry, C.TypeJuicity, NewOutbound)
}

var _ adapter.Outbound = (*Outbound)(nil)

// singboxDialer 适配 sing-box dialer 到 netproxy.Dialer
type singboxDialer struct {
	dialer N.Dialer
}

func (d *singboxDialer) DialContext(ctx context.Context, network string, addr string) (netproxy.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	destination := M.ParseSocksaddrHostPortStr(host, port)
	conn, err := d.dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	return &netproxyConn{conn}, nil
}

// netproxyConn 适配 net.Conn 到 netproxy.Conn
type netproxyConn struct {
	net.Conn
}

func (c *netproxyConn) Close() error {
	return c.Conn.Close()
}

// Outbound Juicity 出站实现
type Outbound struct {
	outbound.Adapter
	logger    logger.ContextLogger
	dialer    N.Dialer
	tlsConfig singTLS.Config
	client    netproxy.Dialer
	server    M.Socksaddr
}

// NewOutbound 创建 Juicity 出站
func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.JuicityOutboundOptions) (adapter.Outbound, error) {
	// 初始化 daeuniverse/outbound 的 direct dialer（只需初始化一次）
	initDirectOnce.Do(func() {
		direct.InitDirectDialers("")
	})

	// TLS 是必需的
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}

	// 创建 sing-box TLS 配置
	tlsConfig, err := singTLS.NewClient(ctx, logger, options.Server, common.PtrValueOrDefault(options.TLS))
	if err != nil {
		return nil, err
	}

	// 创建 dialer
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}

	// 验证必需字段
	if options.UUID == "" {
		return nil, E.New("missing uuid")
	}
	if options.Password == "" {
		return nil, E.New("missing password")
	}

	// 默认拥塞控制
	cc := options.CongestionControl
	if cc == "" {
		cc = "bbr"
	}

	serverAddr := options.ServerOptions.Build()

	// 创建 Go TLS 配置
	//
	// 🔥 P-Box 修复(TLS 选项被丢弃): 原先只手工搬运 server_name / insecure，
	// certificate / certificate_path / alpn / uTLS / ECH 全部静默丢失，自签名证书用户
	// 只能被迫开 insecure。优先从已经构建好的 sing-box TLS 配置派生标准库配置。
	var goTLSConfig *tls.Config
	if stdConfig, stdErr := tlsConfig.STDConfig(); stdErr == nil && stdConfig != nil {
		goTLSConfig = stdConfig.Clone()
	} else {
		goTLSConfig = &tls.Config{
			ServerName:         options.Server,
			InsecureSkipVerify: options.TLS.Insecure,
		}
		if options.TLS.ServerName != "" {
			goTLSConfig.ServerName = options.TLS.ServerName
		}
	}
	// Juicity 跑在 QUIC 之上，ALPN 与最低版本由协议本身决定，必须钉死。
	goTLSConfig.NextProtos = []string{"h3"}
	goTLSConfig.MinVersion = tls.VersionTLS13
	if goTLSConfig.ServerName == "" {
		goTLSConfig.ServerName = options.Server
	}

	// 创建 Juicity dialer
	//
	// 🔥 P-Box 修复(TUN 下路由回环): 原先传的是 daeuniverse 的 direct.SymmetricDirect，
	// 完全绕开 sing-box 的 dialer —— detour / bind_interface / routing_mark 全部失效，
	// 更关键的是在 iOS/Android + TUN auto_route 下，QUIC 的 UDP socket 没有被 protect，
	// 会被 TUN 再次捕获形成回环，连接永远建不起来。这里改用已有的 singboxDialer 适配器
	// （此前定义了却从未被使用）。
	juicityDialer, err := juicity.NewDialer(&singboxDialer{dialer: outboundDialer}, protocol.Header{
		ProxyAddress: serverAddr.String(),
		Feature1:     cc,
		TlsConfig:    goTLSConfig,
		User:         options.UUID,
		Password:     options.Password,
		IsClient:     true,
		Flags:        0,
	})
	if err != nil {
		return nil, E.Cause(err, "create juicity dialer")
	}

	return &Outbound{
		Adapter:   outbound.NewAdapterWithDialerOptions(C.TypeJuicity, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		logger:    logger,
		dialer:    outboundDialer,
		tlsConfig: tlsConfig,
		client:    juicityDialer,
		server:    serverAddr,
	}, nil
}

// juicityConn 包装 netproxy.Conn 为完整的 net.Conn 实现
type juicityConn struct {
	netproxy.Conn
	localAddr  net.Addr
	remoteAddr net.Addr
	closed     atomic.Bool
	mu         sync.Mutex
}

func (c *juicityConn) Read(b []byte) (n int, err error) {
	if c.closed.Load() {
		return 0, io.EOF
	}
	if c.Conn == nil {
		return 0, io.EOF
	}
	defer func() {
		if r := recover(); r != nil {
			n = 0
			err = io.EOF
		}
	}()
	n, err = c.Conn.Read(b)
	if err != nil {
		c.closed.Store(true)
	}
	return
}

func (c *juicityConn) Write(b []byte) (n int, err error) {
	if c.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	if c.Conn == nil {
		return 0, io.ErrClosedPipe
	}
	defer func() {
		if r := recover(); r != nil {
			n = 0
			err = io.ErrClosedPipe
		}
	}()
	return c.Conn.Write(b)
}

func (c *juicityConn) Close() error {
	if c.closed.Swap(true) {
		return nil // 已经关闭
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Conn != nil {
		return c.Conn.Close()
	}
	return nil
}

func (c *juicityConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *juicityConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *juicityConn) SetDeadline(t time.Time) error {
	if c.Conn == nil {
		return nil
	}
	if setter, ok := c.Conn.(interface{ SetDeadline(time.Time) error }); ok {
		return setter.SetDeadline(t)
	}
	return nil
}

func (c *juicityConn) SetReadDeadline(t time.Time) error {
	if c.Conn == nil {
		return nil
	}
	if setter, ok := c.Conn.(interface{ SetReadDeadline(time.Time) error }); ok {
		return setter.SetReadDeadline(t)
	}
	return nil
}

func (c *juicityConn) SetWriteDeadline(t time.Time) error {
	if c.Conn == nil {
		return nil
	}
	if setter, ok := c.Conn.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return setter.SetWriteDeadline(t)
	}
	return nil
}

// DialContext 建立 TCP 连接
func (o *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o.logger.InfoContext(ctx, "outbound connection to ", destination)

	conn, err := o.client.DialContext(ctx, network, destination.String())
	if err != nil {
		return nil, E.Cause(err, "dial juicity")
	}

	if conn == nil {
		return nil, E.New("juicity returned nil connection")
	}

	// 包装连接，添加完整的 net.Conn 实现
	return &juicityConn{
		Conn:       conn,
		localAddr:  &net.TCPAddr{IP: net.IPv4zero, Port: 0},
		remoteAddr: destination.TCPAddr(),
	}, nil
}

// ListenPacket UDP 连接
func (o *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	o.logger.InfoContext(ctx, "outbound packet connection to ", destination)

	conn, err := o.client.DialContext(ctx, N.NetworkUDP, destination.String())
	if err != nil {
		return nil, E.Cause(err, "dial juicity udp")
	}

	if conn == nil {
		return nil, E.New("juicity returned nil udp connection")
	}

	// 将连接转换为 PacketConn
	return &juicityPacketConn{
		conn:        conn,
		localAddr:   &net.UDPAddr{IP: net.IPv4zero, Port: 0},
		destination: destination,
	}, nil
}

// juicityPacketConn 包装 Juicity 连接为 PacketConn
type juicityPacketConn struct {
	conn        netproxy.Conn
	localAddr   net.Addr
	destination M.Socksaddr
	closed      atomic.Bool
	mu          sync.Mutex
}

func (c *juicityPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	if c.closed.Load() {
		return 0, nil, io.EOF
	}
	if c.conn == nil {
		return 0, nil, io.EOF
	}
	defer func() {
		if r := recover(); r != nil {
			n = 0
			addr = nil
			err = io.EOF
		}
	}()
	n, err = c.conn.Read(p)
	if err != nil {
		c.closed.Store(true)
		return 0, nil, err
	}
	return n, c.destination.UDPAddr(), nil
}

func (c *juicityPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if c.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	if c.conn == nil {
		return 0, io.ErrClosedPipe
	}
	defer func() {
		if r := recover(); r != nil {
			n = 0
			err = io.ErrClosedPipe
		}
	}()
	return c.conn.Write(p)
}

func (c *juicityPacketConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

func (c *juicityPacketConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *juicityPacketConn) SetDeadline(t time.Time) error {
	if c.conn == nil {
		return nil
	}
	if setter, ok := c.conn.(interface{ SetDeadline(time.Time) error }); ok {
		return setter.SetDeadline(t)
	}
	return nil
}

func (c *juicityPacketConn) SetReadDeadline(t time.Time) error {
	if c.conn == nil {
		return nil
	}
	if setter, ok := c.conn.(interface{ SetReadDeadline(time.Time) error }); ok {
		return setter.SetReadDeadline(t)
	}
	return nil
}

func (c *juicityPacketConn) SetWriteDeadline(t time.Time) error {
	if c.conn == nil {
		return nil
	}
	if setter, ok := c.conn.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return setter.SetWriteDeadline(t)
	}
	return nil
}

// Close 关闭连接
func (o *Outbound) Close() error {
	return nil
}
