package shadowsocksr

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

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

	"github.com/metacubex/mihomo/transport/shadowsocks/core"
	"github.com/metacubex/mihomo/transport/shadowsocks/shadowstream"
	"github.com/metacubex/mihomo/transport/ssr/obfs"
	"github.com/metacubex/mihomo/transport/ssr/protocol"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.ShadowsocksROutboundOptions](registry, C.TypeShadowsocksR, NewOutbound)
}

type Outbound struct {
	outbound.Adapter
	logger     logger.ContextLogger
	dialer     N.Dialer
	serverAddr M.Socksaddr
	cipher     core.Cipher
	obfs       obfs.Obfs
	protocol   protocol.Protocol
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.ShadowsocksROutboundOptions) (adapter.Outbound, error) {
	// Build server address
	serverAddr := options.ServerOptions.Build()
	_ = net.JoinHostPort(serverAddr.AddrString(), strconv.Itoa(int(serverAddr.Port))) // for logging if needed

	// SSR protocol compatibility: "none" cipher should be "dummy"
	cipher := options.Method
	if cipher == "none" {
		cipher = "dummy"
	}

	// Create cipher
	coreCiph, err := core.PickCipher(cipher, nil, options.Password)
	if err != nil {
		return nil, E.Cause(err, "create cipher")
	}

	var (
		ivSize int
		key    []byte
	)

	if cipher == "dummy" {
		ivSize = 0
		key = core.Kdf(options.Password, 16)
	} else {
		ciph, ok := coreCiph.(*core.StreamCipher)
		if !ok {
			return nil, E.New(cipher, " is not a supported stream cipher in SSR")
		}
		ivSize = ciph.IVSize()
		key = ciph.Key
	}

	// Create obfuscator
	obfsName := options.Obfs
	if obfsName == "" {
		obfsName = "plain"
	}
	obfsInstance, _, err := obfs.PickObfs(obfsName, &obfs.Base{
		Host:   serverAddr.AddrString(),
		Port:   int(serverAddr.Port),
		Key:    key,
		IVSize: ivSize,
		Param:  options.ObfsParam,
	})
	if err != nil {
		return nil, E.Cause(err, "create obfs")
	}

	// Create protocol
	protocolName := options.Protocol
	if protocolName == "" {
		protocolName = "origin"
	}
	protocolInstance, err := protocol.PickProtocol(protocolName, &protocol.Base{
		Key:      key,
		Overhead: 0,
		Param:    options.ProtocolParam,
	})
	if err != nil {
		return nil, E.Cause(err, "create protocol")
	}

	// Create dialer
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}

	return &Outbound{
		Adapter:    outbound.NewAdapterWithDialerOptions(C.TypeShadowsocksR, tag, options.Network.Build(), options.DialerOptions),
		logger:     logger,
		dialer:     outboundDialer,
		serverAddr: serverAddr,
		cipher:     coreCiph,
		obfs:       obfsInstance,
		protocol:   protocolInstance,
	}, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination

	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return h.dialTCP(ctx, destination)
	case N.NetworkUDP:
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
		return h.dialUDP(ctx, destination)
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (h *Outbound) dialTCP(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	// Connect to server
	conn, err := h.dialer.DialContext(ctx, N.NetworkTCP, h.serverAddr)
	if err != nil {
		return nil, E.Cause(err, "connect to server")
	}

	// Apply obfuscation
	conn = h.obfs.StreamConn(conn)

	// Apply cipher
	conn = h.cipher.StreamConn(conn)

	// Get IV for protocol
	var iv []byte
	if streamConn, ok := conn.(*shadowstream.Conn); ok {
		iv, err = streamConn.ObtainWriteIV()
		if err != nil {
			conn.Close()
			return nil, E.Cause(err, "obtain write IV")
		}
	}

	// Apply protocol
	conn = h.protocol.StreamConn(conn, iv)

	// Write destination address (SOCKS5 address format)
	destAddr := serializeSocksAddr(destination)
	_, err = conn.Write(destAddr)
	if err != nil {
		conn.Close()
		return nil, E.Cause(err, "write destination")
	}

	return conn, nil
}

func (h *Outbound) dialUDP(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	// SSR UDP is not commonly supported, return error for now
	return nil, E.New("SSR UDP not supported in this implementation")
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)

	// SSR UDP requires EnhancePacketConn which is mihomo-specific
	// For now, return error as UDP support needs more work
	return nil, E.New("SSR UDP is not fully supported yet")
}

func (h *Outbound) Close() error {
	return nil
}

// serializeSocksAddr converts M.Socksaddr to SOCKS5 address format
func serializeSocksAddr(addr M.Socksaddr) []byte {
	if addr.IsFqdn() {
		// Domain name
		domain := addr.Fqdn
		buf := make([]byte, 1+1+len(domain)+2)
		buf[0] = 0x03 // ATYP: domain
		buf[1] = byte(len(domain))
		copy(buf[2:], domain)
		buf[2+len(domain)] = byte(addr.Port >> 8)
		buf[2+len(domain)+1] = byte(addr.Port)
		return buf
	} else if addr.Addr.Is4() {
		// IPv4
		ip := addr.Addr.As4()
		buf := make([]byte, 1+4+2)
		buf[0] = 0x01 // ATYP: IPv4
		copy(buf[1:], ip[:])
		buf[5] = byte(addr.Port >> 8)
		buf[6] = byte(addr.Port)
		return buf
	} else {
		// IPv6
		ip := addr.Addr.As16()
		buf := make([]byte, 1+16+2)
		buf[0] = 0x04 // ATYP: IPv6
		copy(buf[1:], ip[:])
		buf[17] = byte(addr.Port >> 8)
		buf[18] = byte(addr.Port)
		return buf
	}
}

// ssrPacketConn wraps PacketConn for SSR UDP
type ssrPacketConn struct {
	net.PacketConn
	rAddr net.Addr
}

func (c *ssrPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	// Prepend SOCKS5 address to packet
	socksAddr := M.SocksaddrFromNet(addr)
	header := serializeSocksAddr(socksAddr)
	packet := make([]byte, len(header)+len(b))
	copy(packet, header)
	copy(packet[len(header):], b)
	return c.PacketConn.WriteTo(packet, c.rAddr)
}

func (c *ssrPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, _, err := c.PacketConn.ReadFrom(b)
	if err != nil {
		return 0, nil, err
	}

	// Parse SOCKS5 address from packet
	if n < 1 {
		return 0, nil, E.New("packet too short")
	}

	var addrLen int
	switch b[0] {
	case 0x01: // IPv4
		addrLen = 1 + 4 + 2
	case 0x03: // Domain
		if n < 2 {
			return 0, nil, E.New("packet too short for domain")
		}
		addrLen = 1 + 1 + int(b[1]) + 2
	case 0x04: // IPv6
		addrLen = 1 + 16 + 2
	default:
		return 0, nil, fmt.Errorf("unknown address type: %d", b[0])
	}

	if n < addrLen {
		return 0, nil, E.New("packet too short for address")
	}

	// Parse address
	var addr net.Addr
	switch b[0] {
	case 0x01: // IPv4
		ip := net.IP(b[1:5])
		port := int(b[5])<<8 | int(b[6])
		addr = &net.UDPAddr{IP: ip, Port: port}
	case 0x03: // Domain
		domainLen := int(b[1])
		domain := string(b[2 : 2+domainLen])
		port := int(b[2+domainLen])<<8 | int(b[2+domainLen+1])
		// Try to parse as IP first (in case domain is actually an IP string)
		ip := net.ParseIP(domain)
		if ip == nil {
			// 🔥 P-Box 修复: 使用带超时的 DNS 解析，防止阻塞 goroutine
			resolver := &net.Resolver{}
			resolveCtx, resolveCancel := context.WithTimeout(context.Background(), 5*time.Second)
			ips, err := resolver.LookupIPAddr(resolveCtx, domain)
			resolveCancel()
			if err != nil || len(ips) == 0 {
				return 0, nil, fmt.Errorf("cannot resolve domain %s: %v", domain, err)
			}
			ip = ips[0].IP
		}
		addr = &net.UDPAddr{IP: ip, Port: port}
	case 0x04: // IPv6
		ip := net.IP(b[1:17])
		port := int(b[17])<<8 | int(b[18])
		addr = &net.UDPAddr{IP: ip, Port: port}
	}

	// Shift data
	copy(b, b[addrLen:n])
	return n - addrLen, addr, nil
}
