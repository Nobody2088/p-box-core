package starpass

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

var connIDCounter uint32 = 0

// StarPassConn StarPass 连接
type StarPassConn struct {
	ws          *WebSocketWrapper
	sessionKey  []byte
	connID      uint32
	destination M.Socksaddr
	logger      logger.ContextLogger

	readBuf  []byte
	readPos  int
	readLock sync.Mutex

	writeLock sync.Mutex
	closed    int32
}

// NewStarPassConn 创建 StarPass 连接
func NewStarPassConn(ws *WebSocketWrapper, uuid []byte, destination M.Socksaddr, logger logger.ContextLogger) *StarPassConn {
	// 使用 UUID 作为会话密钥
	sessionKey := make([]byte, 32)
	copy(sessionKey, uuid)

	return &StarPassConn{
		ws:          ws,
		sessionKey:  sessionKey,
		connID:      atomic.AddUint32(&connIDCounter, 1),
		destination: destination,
		logger:      logger,
	}
}

// SendConnectRequest 发送连接请求
func (c *StarPassConn) SendConnectRequest() error {
	// 构建连接请求数据
	// 格式: [1字节地址类型][地址][2字节端口]
	var data []byte

	if c.destination.IsFqdn() {
		domain := c.destination.Fqdn
		data = make([]byte, 0, 1+1+len(domain)+2)
		data = append(data, AddrTypeDomain)
		data = append(data, byte(len(domain)))
		data = append(data, []byte(domain)...)
	} else if c.destination.Addr.Is4() {
		data = make([]byte, 0, 1+4+2)
		data = append(data, AddrTypeIPv4)
		data = append(data, c.destination.Addr.AsSlice()...)
	} else {
		data = make([]byte, 0, 1+16+2)
		data = append(data, AddrTypeIPv6)
		data = append(data, c.destination.Addr.AsSlice()...)
	}

	// 添加端口
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, c.destination.Port)
	data = append(data, portBytes...)

	// 创建混淆消息
	msg := NewObfuscatedMessage(MsgTypeConnectReq, c.connID, data, c.sessionKey)
	encoded := msg.Encode()

	// 通过 WebSocket 发送
	return c.ws.WriteFrame(encoded)
}

// WaitConnectResponse 等待连接响应
func (c *StarPassConn) WaitConnectResponse() error {
	// 读取 WebSocket frame
	frame, err := c.ws.ReadFrame()
	if err != nil {
		return fmt.Errorf("failed to read connect response: %w", err)
	}

	// 解码混淆消息
	msg, err := DecodeObfuscatedMessage(frame, c.sessionKey)
	if err != nil {
		return fmt.Errorf("failed to decode connect response: %w", err)
	}

	// 检查消息类型
	if msg.Type != MsgTypeConnectResp {
		return fmt.Errorf("unexpected message type: %d", msg.Type)
	}

	// 检查连接状态
	if len(msg.Data) > 0 && msg.Data[0] != ConnStatusSuccess {
		return fmt.Errorf("connect failed: status=%d", msg.Data[0])
	}

	return nil
}

// Read 读取数据
func (c *StarPassConn) Read(b []byte) (n int, err error) {
	c.readLock.Lock()
	defer c.readLock.Unlock()

	// 如果缓冲区有数据，先返回缓冲区数据
	if c.readPos < len(c.readBuf) {
		n = copy(b, c.readBuf[c.readPos:])
		c.readPos += n
		if c.readPos >= len(c.readBuf) {
			c.readBuf = nil
			c.readPos = 0
		}
		return n, nil
	}

	// 读取新的 WebSocket frame
	for {
		frame, err := c.ws.ReadFrame()
		if err != nil {
			if err == io.EOF {
				return 0, io.EOF
			}
			return 0, err
		}

		// 解码混淆消息
		msg, err := DecodeObfuscatedMessage(frame, c.sessionKey)
		if err != nil {
			continue // 忽略无效消息
		}

		switch msg.Type {
		case MsgTypeData:
			// 数据消息
			if msg.ConnID == c.connID && len(msg.Data) > 0 {
				n = copy(b, msg.Data)
				if n < len(msg.Data) {
					c.readBuf = msg.Data[n:]
					c.readPos = 0
				}
				return n, nil
			}

		case MsgTypePing:
			// 回复 Pong
			pong := NewObfuscatedMessage(MsgTypePong, 0, nil, c.sessionKey)
			c.ws.WriteFrame(pong.Encode())

		case MsgTypeCloseConn:
			// 连接关闭
			if msg.ConnID == c.connID {
				return 0, io.EOF
			}
		}
	}
}

// Write 写入数据
func (c *StarPassConn) Write(b []byte) (n int, err error) {
	c.writeLock.Lock()
	defer c.writeLock.Unlock()

	if atomic.LoadInt32(&c.closed) == 1 {
		return 0, io.ErrClosedPipe
	}

	// 创建数据消息
	msg := NewObfuscatedMessage(MsgTypeData, c.connID, b, c.sessionKey)
	encoded := msg.Encode()

	// 通过 WebSocket 发送
	if err := c.ws.WriteFrame(encoded); err != nil {
		return 0, err
	}

	return len(b), nil
}

// Close 关闭连接
func (c *StarPassConn) Close() error {
	if !atomic.CompareAndSwapInt32(&c.closed, 0, 1) {
		return nil
	}

	// 发送关闭消息
	msg := NewObfuscatedMessage(MsgTypeCloseConn, c.connID, nil, c.sessionKey)
	c.ws.WriteFrame(msg.Encode())

	return c.ws.conn.Close()
}

// LocalAddr 本地地址
func (c *StarPassConn) LocalAddr() net.Addr {
	return c.ws.conn.LocalAddr()
}

// RemoteAddr 远程地址
func (c *StarPassConn) RemoteAddr() net.Addr {
	return c.destination.TCPAddr()
}

// SetDeadline 设置超时
func (c *StarPassConn) SetDeadline(t time.Time) error {
	return c.ws.conn.SetDeadline(t)
}

// SetReadDeadline 设置读取超时
func (c *StarPassConn) SetReadDeadline(t time.Time) error {
	return c.ws.conn.SetReadDeadline(t)
}

// SetWriteDeadline 设置写入超时
func (c *StarPassConn) SetWriteDeadline(t time.Time) error {
	return c.ws.conn.SetWriteDeadline(t)
}

var _ net.Conn = (*StarPassConn)(nil)
