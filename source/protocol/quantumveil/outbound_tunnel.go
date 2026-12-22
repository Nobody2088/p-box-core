package quantumveil

// 🔥 P-Box: QuantumVeil WebSocket 帧处理 + 虚拟连接封装
// 从 outbound.go 拆分，保持单文件 ≤600 行

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// writeWSFrame writes WebSocket binary frame (client must mask)
func (h *Outbound) writeWSFrame(conn net.Conn, data []byte) error {
	frame := make([]byte, 0, len(data)+14)

	// Byte 0: FIN=1, Opcode=Binary(0x2)
	frame = append(frame, 0x82)

	// Byte 1: Mask=1 + Payload length
	payloadLen := len(data)
	if payloadLen < 126 {
		frame = append(frame, byte(payloadLen)|0x80)
	} else if payloadLen < 65536 {
		frame = append(frame, 126|0x80)
		frame = append(frame, byte(payloadLen>>8), byte(payloadLen))
	} else {
		frame = append(frame, 127|0x80)
		for i := 7; i >= 0; i-- {
			frame = append(frame, byte(payloadLen>>(i*8)))
		}
	}

	// Masking key (4 bytes random)
	maskKey := make([]byte, 4)
	rand.Read(maskKey)
	frame = append(frame, maskKey...)

	// Masked payload
	masked := make([]byte, len(data))
	for i := range data {
		masked[i] = data[i] ^ maskKey[i%4]
	}
	frame = append(frame, masked...)

	_, err := conn.Write(frame)
	return err
}

// readWSFrame reads WebSocket frame
func (h *Outbound) readWSFrame() ([]byte, error) {
	if h.wsReader == nil {
		return nil, fmt.Errorf("websocket reader not initialized")
	}
	// Read byte 0: FIN + Opcode
	b0, err := h.wsReader.ReadByte()
	if err != nil {
		return nil, err
	}

	opcode := b0 & 0x0F
	if opcode == 0x8 { // Close
		return nil, io.EOF
	}
	if opcode == 0x9 { // Ping - respond with Pong
		h.tunnelMu.RLock()
		conn := h.tunnelConn
		h.tunnelMu.RUnlock()
		if conn != nil {
			conn.Write([]byte{0x8A, 0x00})
		}
		return h.readWSFrame()
	}

	// Read byte 1: Mask + Payload length
	b1, err := h.wsReader.ReadByte()
	if err != nil {
		return nil, err
	}

	masked := (b1 & 0x80) != 0
	payloadLen := uint64(b1 & 0x7F)

	// Extended payload length
	if payloadLen == 126 {
		buf := make([]byte, 2)
		if _, err := io.ReadFull(h.wsReader, buf); err != nil {
			return nil, err
		}
		payloadLen = uint64(buf[0])<<8 | uint64(buf[1])
	} else if payloadLen == 127 {
		buf := make([]byte, 8)
		if _, err := io.ReadFull(h.wsReader, buf); err != nil {
			return nil, err
		}
		payloadLen = 0
		for _, b := range buf {
			payloadLen = payloadLen<<8 | uint64(b)
		}
	}

	if payloadLen > 10*1024*1024 {
		return nil, fmt.Errorf("frame too large: %d", payloadLen)
	}

	// Masking key (if masked, server frames usually not masked)
	var maskKey []byte
	if masked {
		maskKey = make([]byte, 4)
		if _, err := io.ReadFull(h.wsReader, maskKey); err != nil {
			return nil, err
		}
	}

	// Payload data
	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(h.wsReader, payload); err != nil {
		return nil, err
	}

	// Unmask if needed
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}

	return payload, nil
}

// qvDeliverTimeout 是向虚拟连接投递数据的最长等待时间。超过说明读端已经停滞，
// 此时关闭该连接，而不是丢弃字节让上层拿到一段损坏的流。
const qvDeliverTimeout = 30 * time.Second

// randByte generates a random byte
func randByte() byte {
	b := make([]byte, 1)
	rand.Read(b)
	return b[0]
}

func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	h.tunnelMu.Lock()
	if h.tunnelConn != nil {
		h.tunnelConn.Close()
		h.tunnelConn = nil
	}
	h.tunnelMu.Unlock()
}

func (h *Outbound) Close() error {
	h.tunnelMu.Lock()
	defer h.tunnelMu.Unlock()
	if h.tunnelConn != nil {
		return h.tunnelConn.Close()
	}
	return nil
}

// qvConn wraps the tunnel connection for a specific stream
type qvConn struct {
	tunnelConn net.Conn
	connID     uint32
	outbound   *Outbound
	remoteAddr M.Socksaddr
	closeOnce  sync.Once

	// Data channel for receiving data from tunnelReader.
	//
	// 🔥 P-Box 修复(goroutine 永久泄漏 / double close): 此前的所有权是乱的 ——
	// tunnelReader 的 defer、MsgTypeCloseConn 分支都会 close(dataChan)，而 qvConn.Close()
	// 反而不关。于是本端主动 Close 后，阻塞在 <-dataChan 上的 Read 没有任何路径能唤醒
	// （SetReadDeadline 又是空实现），每条连接泄漏一个 goroutine 加 256 槽缓冲。
	// 现在改为：dataChan 永不 close，生命周期统一由 done 表达，任何一方都可安全触发。
	dataChan chan []byte
	done     chan struct{}
	readBuf  []byte
}

func (c *qvConn) Read(b []byte) (n int, err error) {
	// First, drain any buffered data
	if len(c.readBuf) > 0 {
		n = copy(b, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}

	select {
	case data := <-c.dataChan:
		n = copy(b, data)
		if n < len(data) {
			c.readBuf = data[n:]
		}
		return n, nil
	case <-c.done:
		// 关闭前可能还有已入队的数据，优先把它们读完，避免丢掉尾包。
		select {
		case data := <-c.dataChan:
			n = copy(b, data)
			if n < len(data) {
				c.readBuf = data[n:]
			}
			return n, nil
		default:
			return 0, io.EOF
		}
	}
}

// deliver 把隧道读到的数据投递给该虚拟连接。
//
// 🔥 P-Box 修复(静默丢数据): 原实现是 `select { case c.dataChan <- data: default: }` ——
// 通道一满就丢包。TCP 之上丢任意一段字节流不会被上层察觉，表现为下载校验失败/页面错乱。
// 现在改为阻塞投递（把背压正确传导回 TCP 窗口），只在连接已关闭或长时间无人读取时放弃，
// 后者直接关闭该虚拟连接而不是继续损坏它的字节流。
func (c *qvConn) deliver(data []byte) {
	select {
	case c.dataChan <- data:
		return
	case <-c.done:
		return
	default:
	}
	timer := time.NewTimer(qvDeliverTimeout)
	defer timer.Stop()
	select {
	case c.dataChan <- data:
	case <-c.done:
	case <-timer.C:
		// 读端长时间不消费：与其静默丢字节，不如断开这条虚拟连接。
		if c.outbound != nil && c.outbound.logger != nil {
			c.outbound.logger.Warn("quantumveil: connection ", c.connID, " stalled, dropping it instead of corrupting the stream")
		}
		c.Close()
	}
}

// shutdown 只做本地关闭（唤醒 Read），不向服务端发送 close 消息。
// 供隧道断开 / 服务端主动关闭这类「对端已经知情」的路径使用。
func (c *qvConn) shutdown() {
	c.closeOnce.Do(func() {
		close(c.done)
	})
}

func (c *qvConn) Write(b []byte) (n int, err error) {
	if c.outbound == nil || c.tunnelConn == nil {
		return 0, io.ErrClosedPipe
	}
	msg := &tunnelMessage{
		Type:   MsgTypeData,
		ConnID: c.connID,
		Data:   b,
	}
	if err := c.outbound.writeTunnelMessage(c.tunnelConn, msg); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *qvConn) Close() error {
	var first bool
	c.closeOnce.Do(func() {
		first = true
		close(c.done)
	})
	if !first {
		return nil
	}

	// Check if outbound is still valid
	if c.outbound == nil {
		return nil
	}

	// Unregister from active connections
	c.outbound.activeConnsMu.Lock()
	delete(c.outbound.activeConns, c.connID)
	c.outbound.activeConnsMu.Unlock()

	// Send close message if connection is still valid
	if c.tunnelConn != nil {
		msg := &tunnelMessage{
			Type:   MsgTypeCloseConn,
			ConnID: c.connID,
		}
		c.outbound.writeTunnelMessage(c.tunnelConn, msg)
	}
	return nil
}

func (c *qvConn) LocalAddr() net.Addr {
	if c.tunnelConn == nil {
		return nil
	}
	return c.tunnelConn.LocalAddr()
}

func (c *qvConn) RemoteAddr() net.Addr {
	return c.remoteAddr.TCPAddr()
}

func (c *qvConn) SetDeadline(t time.Time) error {
	return nil // Virtual connection doesn't support deadline
}

func (c *qvConn) SetReadDeadline(t time.Time) error {
	return nil
}

func (c *qvConn) SetWriteDeadline(t time.Time) error {
	return nil
}

// udpConn wraps TCP connection for UDP over TCP
type udpConn struct {
	net.Conn
	destination M.Socksaddr
}

func (c *udpConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, err = c.Conn.Read(p)
	return n, c.destination.UDPAddr(), err
}

func (c *udpConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	return c.Conn.Write(p)
}
