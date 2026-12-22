package mieru

import (
	"context"
	"net"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mieruclient "github.com/enfein/mieru/v3/apis/client"
	mierucommon "github.com/enfein/mieru/v3/apis/common"
	mierumodel "github.com/enfein/mieru/v3/apis/model"
	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

// RegisterOutbound 注册 Mieru 出站
func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.MieruOutboundOptions](registry, C.TypeMieru, NewOutbound)
}

var _ adapter.Outbound = (*Outbound)(nil)

// singboxDialer 适配 sing-box dialer 到 mieru 的 net.Dialer 接口
type singboxDialer struct {
	dialer N.Dialer
}

func (d *singboxDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	destination := M.ParseSocksaddr(address)
	return d.dialer.DialContext(ctx, network, destination)
}

// singboxPacketDialer 适配 sing-box dialer 到 mieru PacketDialer
type singboxPacketDialer struct {
	dialer N.Dialer
}

func (pd *singboxPacketDialer) ListenPacket(ctx context.Context, network, laddr, raddr string) (net.PacketConn, error) {
	return pd.dialer.ListenPacket(ctx, M.ParseSocksaddr(raddr))
}

// Outbound Mieru 出站实现
type Outbound struct {
	outbound.Adapter
	logger    logger.ContextLogger
	dialer    N.Dialer
	client    mieruclient.Client
	server    M.Socksaddr
	transport string
	portRange string
	mu        sync.Mutex
}

// NewOutbound 创建 Mieru 出站
func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.MieruOutboundOptions) (adapter.Outbound, error) {
	// 创建 dialer
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}

	// 验证必需字段
	if options.Username == "" {
		return nil, E.New("missing username")
	}
	if options.Password == "" {
		return nil, E.New("missing password")
	}

	// 默认传输协议
	transport := options.Transport
	if transport == "" {
		transport = "TCP"
	}
	if transport != "TCP" && transport != "UDP" {
		return nil, E.New("transport must be TCP or UDP")
	}

	// 验证端口配置
	serverAddr := options.ServerOptions.Build()
	if serverAddr.Port == 0 && options.PortRange == "" {
		return nil, E.New("either server_port or port_range must be set")
	}
	if serverAddr.Port != 0 && options.PortRange != "" {
		return nil, E.New("server_port and port_range cannot be set at the same time")
	}

	// 构建 mieru 客户端配置
	config, err := buildMieruClientConfig(options, serverAddr, tag)
	if err != nil {
		return nil, E.Cause(err, "build mieru client config")
	}

	// 创建 mieru 客户端
	client := mieruclient.NewClient()
	if err := client.Store(config); err != nil {
		return nil, E.Cause(err, "store mieru client config")
	}

	return &Outbound{
		Adapter:   outbound.NewAdapterWithDialerOptions(C.TypeMieru, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		logger:    logger,
		dialer:    outboundDialer,
		client:    client,
		server:    serverAddr,
		transport: transport,
		portRange: options.PortRange,
	}, nil
}

// ensureClientRunning 确保客户端正在运行
func (o *Outbound) ensureClientRunning() error {
	o.mu.Lock()
	defer o.mu.Unlock()

	if o.client.IsRunning() {
		return nil
	}

	// 加载配置并设置 dialer
	config, err := o.client.Load()
	if err != nil {
		return err
	}

	config.Dialer = &singboxDialer{dialer: o.dialer}
	config.PacketDialer = &singboxPacketDialer{dialer: o.dialer}

	if err := o.client.Store(config); err != nil {
		return err
	}

	if err := o.client.Start(); err != nil {
		return E.Cause(err, "start mieru client")
	}

	return nil
}

// DialContext 建立 TCP 连接
func (o *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o.logger.InfoContext(ctx, "outbound connection to ", destination)

	if err := o.ensureClientRunning(); err != nil {
		return nil, err
	}

	addr := metadataToMieruNetAddrSpec(network, destination)
	conn, err := o.client.DialContext(ctx, addr)
	if err != nil {
		return nil, E.Cause(err, "dial mieru")
	}

	return conn, nil
}

// ListenPacket UDP 连接
func (o *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	o.logger.InfoContext(ctx, "outbound packet connection to ", destination)

	if err := o.ensureClientRunning(); err != nil {
		return nil, err
	}

	addr := metadataToMieruNetAddrSpec(N.NetworkUDP, destination)
	conn, err := o.client.DialContext(ctx, addr)
	if err != nil {
		return nil, E.Cause(err, "dial mieru udp")
	}

	// 使用 mieru 提供的 UDP 包装器
	packetConn := mierucommon.NewUDPAssociateWrapper(mierucommon.NewPacketOverStreamTunnel(conn))
	return &mieruPacketConn{
		PacketConn:  packetConn,
		destination: destination,
	}, nil
}

// mieruPacketConn 包装 mieru UDP 连接
type mieruPacketConn struct {
	net.PacketConn
	destination M.Socksaddr
}

func (c *mieruPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, addr, err = c.PacketConn.ReadFrom(p)
	if err != nil {
		return
	}
	if addr == nil {
		addr = c.destination.UDPAddr()
	}
	return
}

// Close 关闭连接
func (o *Outbound) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()

	if o.client != nil && o.client.IsRunning() {
		return o.client.Stop()
	}
	return nil
}

// SupportUOT 支持 UDP over TCP
func (o *Outbound) SupportUOT() bool {
	return true
}

// metadataToMieruNetAddrSpec 转换目标地址为 mieru 格式
func metadataToMieruNetAddrSpec(network string, destination M.Socksaddr) mierumodel.NetAddrSpec {
	spec := mierumodel.NetAddrSpec{
		Net: network,
	}
	if destination.IsFqdn() {
		spec.AddrSpec = mierumodel.AddrSpec{
			FQDN: destination.Fqdn,
			Port: int(destination.Port),
		}
	} else {
		spec.AddrSpec = mierumodel.AddrSpec{
			IP:   destination.Addr.AsSlice(),
			Port: int(destination.Port),
		}
	}
	return spec
}

// buildMieruClientConfig 构建 mieru 客户端配置
func buildMieruClientConfig(options option.MieruOutboundOptions, serverAddr M.Socksaddr, profileName string) (*mieruclient.ClientConfig, error) {
	// 传输协议
	var transportProtocol = mierupb.TransportProtocol_UNKNOWN_TRANSPORT_PROTOCOL.Enum()
	switch options.Transport {
	case "TCP", "":
		transportProtocol = mierupb.TransportProtocol_TCP.Enum()
	case "UDP":
		transportProtocol = mierupb.TransportProtocol_UDP.Enum()
	}

	// 服务器地址
	var server *mierupb.ServerEndpoint
	serverHost := serverAddr.AddrString()

	if serverAddr.Addr.IsValid() {
		// IP 地址
		if options.PortRange != "" {
			server = &mierupb.ServerEndpoint{
				IpAddress: proto.String(serverHost),
				PortBindings: []*mierupb.PortBinding{
					{
						PortRange: proto.String(options.PortRange),
						Protocol:  transportProtocol,
					},
				},
			}
		} else {
			server = &mierupb.ServerEndpoint{
				IpAddress: proto.String(serverHost),
				PortBindings: []*mierupb.PortBinding{
					{
						Port:     proto.Int32(int32(serverAddr.Port)),
						Protocol: transportProtocol,
					},
				},
			}
		}
	} else {
		// 域名
		if options.PortRange != "" {
			server = &mierupb.ServerEndpoint{
				DomainName: proto.String(serverHost),
				PortBindings: []*mierupb.PortBinding{
					{
						PortRange: proto.String(options.PortRange),
						Protocol:  transportProtocol,
					},
				},
			}
		} else {
			server = &mierupb.ServerEndpoint{
				DomainName: proto.String(serverHost),
				PortBindings: []*mierupb.PortBinding{
					{
						Port:     proto.Int32(int32(serverAddr.Port)),
						Protocol: transportProtocol,
					},
				},
			}
		}
	}

	config := &mieruclient.ClientConfig{
		Profile: &mierupb.ClientProfile{
			ProfileName: proto.String(profileName),
			User: &mierupb.User{
				Name:     proto.String(options.Username),
				Password: proto.String(options.Password),
			},
			Servers: []*mierupb.ServerEndpoint{server},
		},
		DNSConfig: &mierucommon.ClientDNSConfig{
			BypassDialerDNS: true,
		},
	}

	// 多路复用配置
	if options.Multiplexing != "" {
		if multiplexing, ok := mierupb.MultiplexingLevel_value[options.Multiplexing]; ok {
			config.Profile.Multiplexing = &mierupb.MultiplexingConfig{
				Level: mierupb.MultiplexingLevel(multiplexing).Enum(),
			}
		}
	}

	// 握手模式配置
	if options.HandshakeMode != "" {
		if handshakeMode, ok := mierupb.HandshakeMode_value[options.HandshakeMode]; ok {
			config.Profile.HandshakeMode = (*mierupb.HandshakeMode)(&handshakeMode)
		}
	}

	return config, nil
}

