package quantumveil

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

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

// Tunnel message types
const (
	MsgTypePing        byte = 0x01
	MsgTypePong        byte = 0x02
	MsgTypeConnectReq  byte = 0x03
	MsgTypeConnectResp byte = 0x04
	MsgTypeData        byte = 0x05
	MsgTypeCloseConn   byte = 0x06
)

const (
	ConnStatusSuccess byte = 0x00
	ConnStatusFailed  byte = 0x01
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.QuantumVeilOutboundOptions](registry, C.TypeQuantumVeil, NewOutbound)
}

type Outbound struct {
	outbound.Adapter
	logger     logger.ContextLogger
	dialer     N.Dialer
	serverAddr M.Socksaddr
	tlsConfig  singTLS.Config
	options    option.QuantumVeilOutboundOptions

	// Connection pool
	connPool chan net.Conn
	poolSize int

	// Connection multiplexing
	tunnelConn  net.Conn
	tunnelMu    sync.RWMutex
	nextConnID  uint32
	pendingReqs map[uint32]chan *tunnelResponse
	pendingMu   sync.RWMutex

	// Active virtual connections
	activeConns   map[uint32]*qvConn
	activeConnsMu sync.RWMutex

	// WebSocket + Obfuscation
	wsReader   *bufio.Reader
	sessionKey []byte
}

type tunnelResponse struct {
	status byte
	data   []byte
	err    error
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.QuantumVeilOutboundOptions) (adapter.Outbound, error) {
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}

	ob := &Outbound{
		Adapter:     outbound.NewAdapterWithDialerOptions(C.TypeQuantumVeil, tag, options.Network.Build(), options.DialerOptions),
		logger:      logger,
		dialer:      outboundDialer,
		serverAddr:  options.ServerOptions.Build(),
		options:     options,
		poolSize:    10,
		connPool:    make(chan net.Conn, 10),
		pendingReqs: make(map[uint32]chan *tunnelResponse),
		activeConns: make(map[uint32]*qvConn),
	}

	// Initialize TLS config if provided
	if options.TLS != nil && options.TLS.Enabled {
		ob.tlsConfig, err = singTLS.NewClient(ctx, logger, options.Server, common.PtrValueOrDefault(options.TLS))
		if err != nil {
			return nil, err
		}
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
	// UDP over TCP tunneling
	conn, err := h.dialTCP(ctx, destination)
	if err != nil {
		return nil, err
	}
	return &udpConn{Conn: conn, destination: destination}, nil
}

func (h *Outbound) dialTCP(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	// Get or create tunnel connection
	tunnelConn, err := h.getTunnelConn(ctx)
	if err != nil {
		return nil, E.Cause(err, "failed to establish tunnel connection")
	}

	// Allocate connection ID
	connID := atomic.AddUint32(&h.nextConnID, 1)

	// Create response channel
	respChan := make(chan *tunnelResponse, 1)
	h.pendingMu.Lock()
	h.pendingReqs[connID] = respChan
	h.pendingMu.Unlock()

	defer func() {
		h.pendingMu.Lock()
		delete(h.pendingReqs, connID)
		h.pendingMu.Unlock()
	}()

	// Send connect request (format: [1byte networkLen][network][address])
	addr := destination.String()
	network := "tcp"
	reqData := make([]byte, 1+len(network)+len(addr))
	reqData[0] = byte(len(network))
	copy(reqData[1:], network)
	copy(reqData[1+len(network):], addr)

	req := &tunnelMessage{
		Type:   MsgTypeConnectReq,
		ConnID: connID,
		Data:   reqData,
	}

	if err := h.writeTunnelMessage(tunnelConn, req); err != nil {
		return nil, E.Cause(err, "failed to send connect request")
	}

	// Wait for response
	select {
	case resp := <-respChan:
		if resp.err != nil {
			return nil, resp.err
		}
		if resp.status != ConnStatusSuccess {
			return nil, E.New("connection rejected by server")
		}
		// Create virtual connection with data channel
		c := &qvConn{
			tunnelConn: tunnelConn,
			connID:     connID,
			outbound:   h,
			remoteAddr: destination,
			dataChan:   make(chan []byte, 256),
			done:       make(chan struct{}),
		}
		// Register connection for data dispatch
		h.activeConnsMu.Lock()
		h.activeConns[connID] = c
		h.activeConnsMu.Unlock()
		return c, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(30 * time.Second):
		return nil, E.New("connection timeout")
	}
}

func (h *Outbound) getTunnelConn(ctx context.Context) (net.Conn, error) {
	h.tunnelMu.Lock()
	defer h.tunnelMu.Unlock()

	if h.tunnelConn != nil {
		return h.tunnelConn, nil
	}

	h.logger.InfoContext(ctx, "[QV] Dialing server: ", h.serverAddr)

	// Dial server
	conn, err := h.dialer.DialContext(ctx, N.NetworkTCP, h.serverAddr)
	if err != nil {
		h.logger.ErrorContext(ctx, "[QV] Dial failed: ", err)
		return nil, err
	}
	h.logger.InfoContext(ctx, "[QV] TCP connected to ", h.serverAddr)

	// Wrap with TLS if configured
	if h.tlsConfig != nil {
		h.logger.InfoContext(ctx, "[QV] Starting TLS/Reality handshake...")
		conn, err = singTLS.ClientHandshake(ctx, conn, h.tlsConfig)
		if err != nil {
			h.logger.ErrorContext(ctx, "[QV] TLS handshake failed: ", err)
			conn.Close()
			return nil, E.Cause(err, "TLS handshake failed")
		}
		h.logger.InfoContext(ctx, "[QV] TLS/Reality handshake successful")
	}

	// WebSocket handshake
	h.logger.InfoContext(ctx, "[QV] Starting WebSocket handshake...")
	h.wsReader = bufio.NewReader(conn)
	if err := h.wsHandshake(conn); err != nil {
		h.logger.ErrorContext(ctx, "[QV] WebSocket handshake failed: ", err)
		conn.Close()
		return nil, E.Cause(err, "WebSocket handshake failed")
	}
	h.logger.InfoContext(ctx, "[QV] WebSocket handshake successful")

	// Generate session key from password (for obfuscation)
	h.sessionKey = h.deriveSessionKey()

	h.tunnelConn = conn

	// Start reader goroutine
	go h.tunnelReader(conn)

	h.logger.InfoContext(ctx, "[QV] Tunnel connection established")
	return conn, nil
}

// wsHandshake performs WebSocket upgrade handshake
func (h *Outbound) wsHandshake(conn net.Conn) error {
	// Generate random WebSocket key
	keyBytes := make([]byte, 16)
	rand.Read(keyBytes)
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)

	host := h.options.Server
	path := "/ws"

	// Send HTTP Upgrade request
	request := fmt.Sprintf(
		"GET %s HTTP/1.1\r\n"+
			"Host: %s\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Key: %s\r\n"+
			"Sec-WebSocket-Version: 13\r\n"+
			"Origin: https://%s\r\n"+
			"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\n"+
			"\r\n",
		path, host, wsKey, host)

	if _, err := conn.Write([]byte(request)); err != nil {
		return fmt.Errorf("failed to send upgrade request: %w", err)
	}

	// Read response
	resp, err := http.ReadResponse(h.wsReader, nil)
	if err != nil {
		return fmt.Errorf("failed to read upgrade response: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		return fmt.Errorf("upgrade failed: %s", resp.Status)
	}

	// Verify accept key
	acceptKey := resp.Header.Get("Sec-WebSocket-Accept")
	expectedKey := computeAcceptKey(wsKey)
	if acceptKey != expectedKey {
		return fmt.Errorf("invalid Sec-WebSocket-Accept")
	}

	return nil
}

// deriveSessionKey derives session key from password
func (h *Outbound) deriveSessionKey() []byte {
	if h.options.Password == "" {
		return nil
	}
	hash := sha1.Sum([]byte(h.options.Password))
	return hash[:16]
}

// computeAcceptKey computes WebSocket accept key
func computeAcceptKey(key string) string {
	const magic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	hash := sha1.New()
	hash.Write([]byte(key + magic))
	return base64.StdEncoding.EncodeToString(hash.Sum(nil))
}

func (h *Outbound) tunnelReader(conn net.Conn) {
	// Panic recovery to prevent crashes
	defer func() {
		if r := recover(); r != nil {
			h.logger.Error("tunnel reader panic recovered: ", r)
		}
	}()

	defer func() {
		h.tunnelMu.Lock()
		if h.tunnelConn == conn {
			h.tunnelConn = nil
			h.wsReader = nil
		}
		h.tunnelMu.Unlock()

		// 🔥 P-Box 修复(误杀新隧道上的连接): activeConns 是整个 outbound 共享的。
		// InterfaceUpdated / 隧道重连时，旧 reader 往往在新隧道已经建立、新连接已经注册
		// 之后才从 Read 错误里返回，原实现无差别清空整张表，把新隧道上刚建好的连接一并
		// 关掉（移动端每次网络切换都会走到这条路径）。现在只清理属于本条隧道的连接。
		h.activeConnsMu.Lock()
		for id, c := range h.activeConns {
			if c.tunnelConn != conn {
				continue
			}
			delete(h.activeConns, id)
			c.shutdown()
		}
		h.activeConnsMu.Unlock()

		conn.Close()
	}()

	for {
		msg, err := h.readTunnelMessage(conn)
		if err != nil {
			if err != io.EOF {
				h.logger.Error("tunnel read error: ", err)
			}
			return
		}

		switch msg.Type {
		case MsgTypeConnectResp:
			h.pendingMu.RLock()
			respChan, ok := h.pendingReqs[msg.ConnID]
			h.pendingMu.RUnlock()
			if ok {
				status := ConnStatusFailed
				if len(msg.Data) > 0 {
					status = msg.Data[0]
				}
				respChan <- &tunnelResponse{status: status}
			}
		case MsgTypeData:
			// Dispatch data to the correct virtual connection
			h.activeConnsMu.RLock()
			c, ok := h.activeConns[msg.ConnID]
			h.activeConnsMu.RUnlock()
			if ok && len(msg.Data) > 0 {
				c.deliver(msg.Data)
			}
		case MsgTypeCloseConn:
			// Server closed connection
			h.activeConnsMu.Lock()
			c, ok := h.activeConns[msg.ConnID]
			if ok {
				delete(h.activeConns, msg.ConnID)
			}
			h.activeConnsMu.Unlock()
			if ok {
				// 对端已经知道连接结束了，只做本地关闭，不再回发 close 消息。
				c.shutdown()
			}
		case MsgTypePing:
			// Respond with pong
			pong := &tunnelMessage{Type: MsgTypePong, ConnID: msg.ConnID}
			h.writeTunnelMessage(conn, pong)
		}
	}
}

type tunnelMessage struct {
	Type   byte
	ConnID uint32
	Data   []byte
}

func (h *Outbound) writeTunnelMessage(conn net.Conn, msg *tunnelMessage) error {
	// Build obfuscated message
	obfData := h.buildObfuscatedMessage(msg)

	// Wrap in WebSocket frame
	return h.writeWSFrame(conn, obfData)
}

func (h *Outbound) readTunnelMessage(conn net.Conn) (*tunnelMessage, error) {
	// Read WebSocket frame
	frameData, err := h.readWSFrame()
	if err != nil {
		return nil, err
	}

	// Parse obfuscated message
	return h.parseObfuscatedMessage(frameData)
}

// buildObfuscatedMessage builds obfuscated message format
// Format: [1byte: type<<4|paddingLen][padding 1-8bytes][4bytes connID][4bytes dataLen][data]
func (h *Outbound) buildObfuscatedMessage(msg *tunnelMessage) []byte {
	// Generate random padding (1-8 bytes)
	paddingLen := (randByte() % 8) + 1
	padding := make([]byte, paddingLen)
	rand.Read(padding)

	// Build header
	header := make([]byte, 0, 1+int(paddingLen)+4+4+len(msg.Data))
	header = append(header, (msg.Type<<4)|(paddingLen&0x0F))
	header = append(header, padding...)

	// ConnID (4 bytes)
	connIDBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(connIDBytes, msg.ConnID)
	header = append(header, connIDBytes...)

	// Data length (4 bytes)
	dataLenBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(dataLenBytes, uint32(len(msg.Data)))
	header = append(header, dataLenBytes...)

	// XOR encrypt header
	if len(h.sessionKey) > 0 {
		for i := range header {
			header[i] ^= h.sessionKey[i%len(h.sessionKey)]
		}
	}

	// Append data (not encrypted, protected by TLS)
	header = append(header, msg.Data...)

	return header
}

// parseObfuscatedMessage parses obfuscated message
func (h *Outbound) parseObfuscatedMessage(data []byte) (*tunnelMessage, error) {
	if len(data) < 1 {
		return nil, fmt.Errorf("data too short")
	}

	// XOR decrypt first byte
	firstByte := data[0]
	if len(h.sessionKey) > 0 {
		firstByte ^= h.sessionKey[0]
	}

	msgType := firstByte >> 4
	paddingLen := int(firstByte & 0x0F)

	offset := 1 + paddingLen
	if len(data) < offset+8 {
		return nil, fmt.Errorf("data too short for header")
	}

	// XOR decrypt padding (skip)
	// XOR decrypt ConnID
	connIDBytes := make([]byte, 4)
	copy(connIDBytes, data[offset:offset+4])
	if len(h.sessionKey) > 0 {
		for i := range connIDBytes {
			connIDBytes[i] ^= h.sessionKey[(1+paddingLen+i)%len(h.sessionKey)]
		}
	}
	connID := binary.BigEndian.Uint32(connIDBytes)

	// XOR decrypt data length
	dataLenBytes := make([]byte, 4)
	copy(dataLenBytes, data[offset+4:offset+8])
	if len(h.sessionKey) > 0 {
		for i := range dataLenBytes {
			dataLenBytes[i] ^= h.sessionKey[(1+paddingLen+4+i)%len(h.sessionKey)]
		}
	}
	dataLen := binary.BigEndian.Uint32(dataLenBytes)

	// Extract data
	//
	// 🔥 P-Box 修复(整数溢出 → 越界 panic): 原判断是 `uint32(len(data)) < uint32(dataStart)+dataLen`。
	// 右侧是 32 位加法，服务端（或中间人）给一个 dataLen=0xFFFFFFF6 就会回绕成一个很小的数，
	// 检查通过；随后 `data[dataStart : dataStart+int(dataLen)]` 用 64 位算术切片，直接越界 panic。
	// panic 被 tunnelReader 的 recover 兜住，但它的 defer 会拆掉整条隧道上的所有连接。
	// 改成用减法比较，不会溢出。
	dataStart := offset + 8
	if dataLen > uint32(len(data)-dataStart) {
		return nil, fmt.Errorf("data too short for payload")
	}

	return &tunnelMessage{
		Type:   msgType,
		ConnID: connID,
		Data:   data[dataStart : dataStart+int(dataLen)],
	}, nil
}

var _ adapter.Outbound = (*Outbound)(nil)
var _ adapter.InterfaceUpdateListener = (*Outbound)(nil)
