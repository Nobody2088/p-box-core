package starpass

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
)

// WebSocket 消息类型
const (
	MsgTypePing        byte = 0x01
	MsgTypePong        byte = 0x02
	MsgTypeConnectReq  byte = 0x03
	MsgTypeConnectResp byte = 0x04
	MsgTypeData        byte = 0x05
	MsgTypeCloseConn   byte = 0x06
)

// 连接状态
const (
	ConnStatusSuccess byte = 0x00
	ConnStatusFailed  byte = 0x01
)

// WebSocketWrapper 包装 TLS 连接为 WebSocket
type WebSocketWrapper struct {
	conn   net.Conn
	reader *bufio.Reader
}

// NewWebSocketWrapper 创建 WebSocket 包装器
func NewWebSocketWrapper(conn net.Conn) *WebSocketWrapper {
	return &WebSocketWrapper{
		conn:   conn,
		reader: bufio.NewReader(conn),
	}
}

// ClientHandshake 客户端 WebSocket 握手
func (ws *WebSocketWrapper) ClientHandshake(host string) error {
	// 生成随机 WebSocket key
	keyBytes := make([]byte, 16)
	rand.Read(keyBytes)
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)

	// 发送 HTTP Upgrade 请求
	request := fmt.Sprintf(
		"GET /ws HTTP/1.1\r\n"+
			"Host: %s\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Key: %s\r\n"+
			"Sec-WebSocket-Version: 13\r\n"+
			"Origin: https://%s\r\n"+
			"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\n"+
			"\r\n",
		host, wsKey, host)

	if _, err := ws.conn.Write([]byte(request)); err != nil {
		return fmt.Errorf("failed to send WebSocket upgrade request: %w", err)
	}

	// 读取服务器响应
	resp, err := http.ReadResponse(ws.reader, nil)
	if err != nil {
		return fmt.Errorf("failed to read WebSocket upgrade response: %w", err)
	}
	defer resp.Body.Close()

	// 验证响应
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return fmt.Errorf("WebSocket upgrade failed: %s", resp.Status)
	}

	acceptKey := resp.Header.Get("Sec-WebSocket-Accept")
	expectedKey := computeAcceptKey(wsKey)
	if acceptKey != expectedKey {
		return fmt.Errorf("invalid Sec-WebSocket-Accept")
	}

	return nil
}

// WriteFrame 写入 WebSocket frame (客户端必须 mask)
func (ws *WebSocketWrapper) WriteFrame(data []byte) error {
	frame := make([]byte, 0, len(data)+14)

	// Byte 0: FIN + Opcode (Binary)
	frame = append(frame, 0x82)

	// Byte 1: Mask + Payload length (客户端必须 mask)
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

	_, err := ws.conn.Write(frame)
	return err
}

// ReadFrame 读取 WebSocket frame
func (ws *WebSocketWrapper) ReadFrame() ([]byte, error) {
	// Read byte 0: FIN + Opcode
	b0, err := ws.reader.ReadByte()
	if err != nil {
		return nil, err
	}

	opcode := b0 & 0x0F

	// 处理控制帧
	if opcode == 0x8 { // Close
		return nil, io.EOF
	}
	if opcode == 0x9 { // Ping
		ws.conn.Write([]byte{0x8A, 0x00}) // Pong
		return ws.ReadFrame()
	}

	// Read byte 1: Mask + Payload length
	b1, err := ws.reader.ReadByte()
	if err != nil {
		return nil, err
	}

	masked := (b1 & 0x80) != 0
	payloadLen := uint64(b1 & 0x7F)

	// Extended payload length
	if payloadLen == 126 {
		ext := make([]byte, 2)
		if _, err := io.ReadFull(ws.reader, ext); err != nil {
			return nil, err
		}
		payloadLen = uint64(binary.BigEndian.Uint16(ext))
	} else if payloadLen == 127 {
		ext := make([]byte, 8)
		if _, err := io.ReadFull(ws.reader, ext); err != nil {
			return nil, err
		}
		payloadLen = binary.BigEndian.Uint64(ext)
	}

	// Read mask key if present
	var maskKey []byte
	if masked {
		maskKey = make([]byte, 4)
		if _, err := io.ReadFull(ws.reader, maskKey); err != nil {
			return nil, err
		}
	}

	// Read payload
	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(ws.reader, payload); err != nil {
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

// computeAcceptKey 计算 WebSocket Accept Key
func computeAcceptKey(key string) string {
	const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	h := sha1.New()
	h.Write([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// ObfuscatedMessage 混淆消息
type ObfuscatedMessage struct {
	Type       byte
	ConnID     uint32
	Data       []byte
	sessionKey []byte
}

// NewObfuscatedMessage 创建混淆消息
func NewObfuscatedMessage(msgType byte, connID uint32, data []byte, sessionKey []byte) *ObfuscatedMessage {
	return &ObfuscatedMessage{
		Type:       msgType,
		ConnID:     connID,
		Data:       data,
		sessionKey: sessionKey,
	}
}

// Encode 编码混淆消息
// 格式: [1字节:类型+padding长度][随机padding 1-8字节][4字节ConnID][4字节长度][数据]
func (m *ObfuscatedMessage) Encode() []byte {
	// 生成随机 padding (1-8 字节)
	paddingLen := (randByte() % 8) + 1
	padding := make([]byte, paddingLen)
	rand.Read(padding)

	// 构建头部
	header := make([]byte, 0, 1+int(paddingLen)+4+4+len(m.Data))
	header = append(header, (m.Type<<4)|(paddingLen&0x0F))
	header = append(header, padding...)

	// ConnID (4字节)
	connIDBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(connIDBytes, m.ConnID)
	header = append(header, connIDBytes...)

	// 数据长度 (4字节)
	dataLenBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(dataLenBytes, uint32(len(m.Data)))
	header = append(header, dataLenBytes...)

	// XOR 加密头部
	if len(m.sessionKey) > 0 {
		for i := range header {
			header[i] ^= m.sessionKey[i%len(m.sessionKey)]
		}
	}

	// 添加数据
	header = append(header, m.Data...)
	return header
}

// DecodeObfuscatedMessage 解码混淆消息
func DecodeObfuscatedMessage(data []byte, sessionKey []byte) (*ObfuscatedMessage, error) {
	if len(data) < 1 {
		return nil, fmt.Errorf("data too short")
	}

	// XOR 解密第一个字节
	firstByte := data[0]
	if len(sessionKey) > 0 {
		firstByte ^= sessionKey[0]
	}

	msgType := firstByte >> 4
	paddingLen := int(firstByte & 0x0F)

	minLen := 1 + paddingLen + 4 + 4
	if len(data) < minLen {
		return nil, fmt.Errorf("data too short for header")
	}

	// XOR 解密其余头部
	header := make([]byte, minLen)
	copy(header, data[:minLen])
	if len(sessionKey) > 0 {
		for i := range header {
			header[i] ^= sessionKey[i%len(sessionKey)]
		}
	}

	// 解析 ConnID 和数据长度
	offset := 1 + paddingLen
	connID := binary.BigEndian.Uint32(header[offset : offset+4])
	dataLen := binary.BigEndian.Uint32(header[offset+4 : offset+8])

	// 读取数据
	dataStart := minLen
	if len(data) < dataStart+int(dataLen) {
		return nil, fmt.Errorf("data too short for payload")
	}

	return &ObfuscatedMessage{
		Type:       msgType,
		ConnID:     connID,
		Data:       data[dataStart : dataStart+int(dataLen)],
		sessionKey: sessionKey,
	}, nil
}

func randByte() byte {
	b := make([]byte, 1)
	rand.Read(b)
	return b[0]
}
