package starpass

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	singTLS "github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	singBufio "github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	Version = 0x01

	CmdTCP = 0x01
	CmdUDP = 0x02

	AddrTypeIPv4   = 0x01
	AddrTypeDomain = 0x02
	AddrTypeIPv6   = 0x03
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.StarPassOutboundOptions](registry, C.TypeStarPass, NewOutbound)
}

type Outbound struct {
	outbound.Adapter
	logger     logger.ContextLogger
	dialer     N.Dialer
	serverAddr M.Socksaddr
	uuid       [16]byte
	tlsConfig  singTLS.Config
	options    option.StarPassOutboundOptions
	chameleon  *Chameleon

	// Mux 复用
	muxClient *MuxClient
	muxMu     sync.Mutex

	// ZKAuth 密钥 (使用 UUID 本身作为密钥)
	zkSecret []byte
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.StarPassOutboundOptions) (adapter.Outbound, error) {
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}

	// 解析 UUID
	uuid, err := parseUUID(options.UUID)
	if err != nil {
		return nil, E.Cause(err, "invalid UUID")
	}

	ob := &Outbound{
		Adapter:    outbound.NewAdapterWithDialerOptions(C.TypeStarPass, tag, options.Network.Build(), options.DialerOptions),
		logger:     logger,
		dialer:     outboundDialer,
		serverAddr: options.ServerOptions.Build(),
		uuid:       uuid,
		options:    options,
	}

	// 初始化 TLS 配置（参考 VLESS 实现）
	if options.TLS != nil {
		ob.tlsConfig, err = singTLS.NewClient(ctx, logger, options.Server, common.PtrValueOrDefault(options.TLS))
		if err != nil {
			return nil, err
		}
	}

	// 初始化 Chameleon 伪装器
	if options.Chameleon != nil && options.Chameleon.Enabled {
		ob.chameleon = NewChameleon(options.Chameleon)
		logger.Info("[StarPass] Chameleon enabled with ", len(options.Chameleon.Targets), " targets")
	}

	// 初始化 ZKAuth 密钥
	if options.ZKAuth {
		ob.zkSecret = uuid[:] // 使用 UUID 作为密钥
		logger.Info("[StarPass] ZKAuth enabled")
	}

	// Mux 会在第一次连接时初始化
	if options.Mux {
		logger.Info("[StarPass] Mux multiplexing enabled")
	}

	return ob, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return h.dialTCP(ctx, destination)
	case N.NetworkUDP:
		conn, err := h.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return singBufio.NewBindPacketConn(conn, destination), nil
	default:
		return nil, E.New("unsupported network: ", network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	conn, err := h.dialTCP(ctx, destination)
	if err != nil {
		return nil, err
	}
	return &udpConn{Conn: conn, destination: destination}, nil
}

func (h *Outbound) dialTCP(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	// 如果启用 Mux，使用复用连接
	if h.options.Mux {
		return h.dialMux(ctx, destination)
	}

	return h.dialDirect(ctx, destination)
}

// dialMux 通过 Mux 复用连接
func (h *Outbound) dialMux(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	h.muxMu.Lock()
	client := h.muxClient
	h.muxMu.Unlock()

	// 检查现有 Mux 客户端是否可用
	if client == nil {
		// 创建新的 Mux 连接
		baseConn, err := h.dialBaseConn(ctx)
		if err != nil {
			return nil, err
		}

		h.muxMu.Lock()
		if h.muxClient == nil {
			h.muxClient = NewMuxClient(baseConn)
			h.logger.InfoContext(ctx, "[StarPass] Mux client created")
		} else {
			// 🔥 P-Box 修复: 另一个 goroutine 已经创建了 Mux 客户端，关闭多余的连接
			baseConn.Close()
		}
		client = h.muxClient
		h.muxMu.Unlock()
	}

	// 打开新流
	stream, err := client.OpenStream(destination.String())
	if err != nil {
		// Mux 客户端可能已关闭，重置并重试
		h.muxMu.Lock()
		h.muxClient = nil
		h.muxMu.Unlock()
		return nil, E.Cause(err, "open mux stream failed")
	}

	h.logger.InfoContext(ctx, "[StarPass] Mux stream opened to ", destination)
	return stream, nil
}

// dialBaseConn 建立基础 TLS 连接并发送 Mux 握手
func (h *Outbound) dialBaseConn(ctx context.Context) (net.Conn, error) {
	h.logger.InfoContext(ctx, "[StarPass] Dialing base connection to server (Mux mode)")

	conn, err := h.dialer.DialContext(ctx, N.NetworkTCP, h.serverAddr)
	if err != nil {
		return nil, E.Cause(err, "dial server failed")
	}

	// TLS 握手
	if h.tlsConfig != nil {
		tlsConn, err := singTLS.ClientHandshake(ctx, conn, h.tlsConfig)
		if err != nil {
			conn.Close()
			return nil, E.Cause(err, "TLS handshake failed")
		}
		conn = tlsConn
		h.logger.InfoContext(ctx, "[StarPass] TLS handshake successful")
	}

	// 发送 StarPass 协议头 (Mux 模式)
	// 服务器需要先解析 StarPass 头，然后才进入 Mux 会话
	if err := h.sendMuxHeader(conn); err != nil {
		conn.Close()
		return nil, E.Cause(err, "send mux header failed")
	}

	// 读取服务器响应
	if err := h.readMuxResponse(conn); err != nil {
		conn.Close()
		return nil, E.Cause(err, "read mux response failed")
	}

	h.logger.InfoContext(ctx, "[StarPass] Mux protocol handshake successful")
	return conn, nil
}

// sendMuxHeader 发送 Mux 模式的 StarPass 协议头
func (h *Outbound) sendMuxHeader(conn net.Conn) error {
	// 版本
	if _, err := conn.Write([]byte{Version}); err != nil {
		return err
	}

	// UUID
	if _, err := conn.Write(h.uuid[:]); err != nil {
		return err
	}

	// Addons - 包含 "mux" 标记和可选的 zkauth
	var addons []byte
	if len(h.zkSecret) > 0 {
		// ZKAuth + Mux
		zkAddons := BuildZKAuthAddons(h.uuid, h.zkSecret)
		addons = append([]byte("mux:"), zkAddons...)
	} else {
		// 仅 Mux
		addons = []byte("mux")
	}

	if _, err := conn.Write([]byte{byte(len(addons))}); err != nil {
		return err
	}
	if len(addons) > 0 {
		if _, err := conn.Write(addons); err != nil {
			return err
		}
	}

	// 命令 - Mux 模式使用特殊命令或 TCP
	if _, err := conn.Write([]byte{CmdTCP}); err != nil {
		return err
	}

	// 端口 (0 表示 Mux 模式, 不针对特定目标)
	if _, err := conn.Write([]byte{0x00, 0x00}); err != nil {
		return err
	}

	// 地址类型和地址 (占位符)
	if _, err := conn.Write([]byte{AddrTypeIPv4, 0, 0, 0, 0}); err != nil {
		return err
	}

	return nil
}

// readMuxResponse 读取 Mux 模式的服务器响应
func (h *Outbound) readMuxResponse(conn net.Conn) error {
	// 版本
	version := make([]byte, 1)
	if _, err := io.ReadFull(conn, version); err != nil {
		return err
	}
	if version[0] != Version {
		return fmt.Errorf("version mismatch: %d", version[0])
	}

	// Addons 长度
	addonsLen := make([]byte, 1)
	if _, err := io.ReadFull(conn, addonsLen); err != nil {
		return err
	}

	// 跳过 Addons
	if addonsLen[0] > 0 {
		addons := make([]byte, addonsLen[0])
		if _, err := io.ReadFull(conn, addons); err != nil {
			return err
		}
	}

	return nil
}

// dialDirect 直接连接 (不使用 Mux)
func (h *Outbound) dialDirect(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	h.logger.InfoContext(ctx, "[StarPass] Dialing server: ", h.serverAddr)

	// 连接服务器
	conn, err := h.dialer.DialContext(ctx, N.NetworkTCP, h.serverAddr)
	if err != nil {
		return nil, E.Cause(err, "dial server failed")
	}

	// TLS/Reality 握手
	if h.tlsConfig != nil {
		h.logger.InfoContext(ctx, "[StarPass] Starting TLS handshake...")
		tlsConn, err := singTLS.ClientHandshake(ctx, conn, h.tlsConfig)
		if err != nil {
			conn.Close()
			return nil, E.Cause(err, "TLS handshake failed")
		}
		conn = tlsConn
		h.logger.InfoContext(ctx, "[StarPass] TLS handshake successful")
	}

	// 包装连接以异步发送协议头
	wrappedConn := &starpassConn{
		Conn:           conn,
		uuid:           h.uuid,
		destination:    destination,
		headerSent:     false,
		responseParsed: false,
		zkSecret:       h.zkSecret,     // 传递 ZKAuth 密钥
		flow:           h.options.Flow, // 传递 flow 模式，在 Addons 中协商
	}
	wrappedConn.responseCond = sync.NewCond(&wrappedConn.mu)

	h.logger.InfoContext(ctx, "[StarPass] Connection established to ", destination)

	// 根据 flow 模式选择流控实现
	if h.options.Flow == "star-vision" {
		// StarVision 智能流控 - 使用 StarPass 专用协议
		h.logger.InfoContext(ctx, "[StarPass] StarVision flow control enabled")
		return NewChameleonConn(NewStarVisionConn(wrappedConn, nil), h.chameleon), nil
	}
	if h.options.Flow == "xtls-rprx-vision" || h.options.Flow == "vision" {
		// 标准 Vision 流控 (VLESS 兼容)
		h.logger.InfoContext(ctx, "[StarPass] Vision flow control enabled")
		return NewChameleonConn(NewVisionConn(wrappedConn), h.chameleon), nil
	}

	// 如果启用 Turbo 模式（Naive 兼容高性能）
	if h.options.Flow == "turbo" {
		h.logger.InfoContext(ctx, "[StarPass] Turbo mode enabled (Naive-compatible)")
		return NewChameleonConn(NewTurboConn(wrappedConn), h.chameleon), nil
	}

	// 应用 Chameleon 伪装
	return NewChameleonConn(wrappedConn, h.chameleon), nil
}

func (h *Outbound) writeRequest(conn net.Conn, destination M.Socksaddr) error {
	// 版本
	if _, err := conn.Write([]byte{Version}); err != nil {
		return err
	}

	// UUID
	if _, err := conn.Write(h.uuid[:]); err != nil {
		return err
	}

	// Addons (暂无)
	if _, err := conn.Write([]byte{0x00}); err != nil {
		return err
	}

	// 命令
	if _, err := conn.Write([]byte{CmdTCP}); err != nil {
		return err
	}

	// 端口
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, destination.Port)
	if _, err := conn.Write(portBytes); err != nil {
		return err
	}

	// 地址
	if destination.IsFqdn() {
		domain := destination.Fqdn
		if _, err := conn.Write([]byte{AddrTypeDomain, byte(len(domain))}); err != nil {
			return err
		}
		if _, err := conn.Write([]byte(domain)); err != nil {
			return err
		}
	} else if !destination.Addr.IsValid() {
		// 地址无效，返回错误
		return fmt.Errorf("invalid destination address")
	} else if destination.Addr.Is4() {
		if _, err := conn.Write([]byte{AddrTypeIPv4}); err != nil {
			return err
		}
		if _, err := conn.Write(destination.Addr.AsSlice()); err != nil {
			return err
		}
	} else {
		if _, err := conn.Write([]byte{AddrTypeIPv6}); err != nil {
			return err
		}
		if _, err := conn.Write(destination.Addr.AsSlice()); err != nil {
			return err
		}
	}

	return nil
}

func (h *Outbound) readResponse(conn net.Conn) error {
	// 版本
	version := make([]byte, 1)
	if _, err := io.ReadFull(conn, version); err != nil {
		return err
	}
	if version[0] != Version {
		return fmt.Errorf("version mismatch: %d", version[0])
	}

	// Addons 长度
	addonsLen := make([]byte, 1)
	if _, err := io.ReadFull(conn, addonsLen); err != nil {
		return err
	}

	// 跳过 Addons
	if addonsLen[0] > 0 {
		addons := make([]byte, addonsLen[0])
		if _, err := io.ReadFull(conn, addons); err != nil {
			return err
		}
	}

	return nil
}

func (h *Outbound) InterfaceUpdated(ctx context.Context) {}

func (h *Outbound) Close() error {
	// 清理 Mux 客户端
	h.muxMu.Lock()
	if h.muxClient != nil {
		h.muxClient.Close()
		h.muxClient = nil
	}
	h.muxMu.Unlock()
	return nil
}

var _ adapter.Outbound = (*Outbound)(nil)
var _ adapter.InterfaceUpdateListener = (*Outbound)(nil)
