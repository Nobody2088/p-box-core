package starpass

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// StarPass 原生 Mux 支持 (客户端实现)
// 与服务端 mux.go 协议兼容

// Mux 帧类型
const (
	MuxFrameData  byte = 0x00 // 数据帧
	MuxFrameOpen  byte = 0x01 // 打开流
	MuxFrameClose byte = 0x02 // 关闭流
	MuxFramePing  byte = 0x03 // 心跳
	MuxFramePong  byte = 0x04 // 心跳响应
	MuxFrameReset byte = 0x05 // 重置连接
)

// Mux 帧格式:
// +------+--------+--------+---------+
// | Type | Stream | Length | Payload |
// +------+--------+--------+---------+
// |  1   |   2    |   2    |    N    |
// +------+--------+--------+---------+

const (
	MuxHeaderLen     = 5
	MuxMaxPayloadLen = 65535
	MuxMaxStreams    = 1024
	// muxDeliverTimeout 向单条流投递数据的最长等待。超过说明读端已停滞，
	// 此时关闭该流，而不是丢字节让上层拿到损坏的流。
	muxDeliverTimeout = 30 * time.Second
)

// MuxFrame Mux 帧
type MuxFrame struct {
	Type     byte
	StreamID uint16
	Payload  []byte
}

// EncodeMuxFrame 编码 Mux 帧
func EncodeMuxFrame(frame *MuxFrame) []byte {
	buf := make([]byte, MuxHeaderLen+len(frame.Payload))
	buf[0] = frame.Type
	binary.BigEndian.PutUint16(buf[1:3], frame.StreamID)
	binary.BigEndian.PutUint16(buf[3:5], uint16(len(frame.Payload)))
	copy(buf[MuxHeaderLen:], frame.Payload)
	return buf
}

// DecodeMuxFrame 解码 Mux 帧
func DecodeMuxFrame(r io.Reader) (*MuxFrame, error) {
	header := make([]byte, MuxHeaderLen)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}

	frame := &MuxFrame{
		Type:     header[0],
		StreamID: binary.BigEndian.Uint16(header[1:3]),
	}

	payloadLen := binary.BigEndian.Uint16(header[3:5])
	if payloadLen > 0 {
		frame.Payload = make([]byte, payloadLen)
		if _, err := io.ReadFull(r, frame.Payload); err != nil {
			return nil, err
		}
	}

	return frame, nil
}

// MuxClient Mux 客户端会话
type MuxClient struct {
	conn    net.Conn
	streams map[uint16]*MuxClientStream
	mu      sync.RWMutex
	nextID  uint32
	closed  bool
	closeCh chan struct{}

	writeMu sync.Mutex // 写锁，保证帧完整性
}

// NewMuxClient 创建 Mux 客户端
func NewMuxClient(conn net.Conn) *MuxClient {
	c := &MuxClient{
		conn:    conn,
		streams: make(map[uint16]*MuxClientStream),
		closeCh: make(chan struct{}),
		nextID:  1, // 客户端使用奇数 ID
	}

	// 启动读取循环
	go c.readLoop()

	// 启动心跳
	go c.keepAlive()

	return c
}

// OpenStream 打开新流
func (c *MuxClient) OpenStream(targetAddr string) (*MuxClientStream, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, fmt.Errorf("session closed")
	}

	if len(c.streams) >= MuxMaxStreams {
		c.mu.Unlock()
		return nil, fmt.Errorf("too many streams")
	}

	// 分配流 ID (客户端使用奇数)
	//
	// 🔥 P-Box 修复(ID 回绕碰撞): nextID 是 uint32 单调递增后强转 uint16，
	// 累计开到第 32768 条流就会回绕并覆盖 map 里仍然活跃的同 ID 流，两条连接的数据
	// 直接串在一起。长期运行的单个 mux 会话很容易到达。这里跳过仍在使用的 ID。
	var streamID uint16
	for i := 0; i < MuxMaxStreams+1; i++ {
		candidate := uint16(atomic.AddUint32(&c.nextID, 2) - 2)
		if _, inUse := c.streams[candidate]; !inUse {
			streamID = candidate
			break
		}
		if i == MuxMaxStreams {
			c.mu.Unlock()
			return nil, fmt.Errorf("no free stream id")
		}
	}

	stream := newMuxClientStream(c, streamID, targetAddr)
	c.streams[streamID] = stream
	c.mu.Unlock()

	// 发送 Open 帧，payload 包含目标地址
	frame := &MuxFrame{
		Type:     MuxFrameOpen,
		StreamID: streamID,
		Payload:  []byte(targetAddr),
	}
	if err := c.writeFrame(frame); err != nil {
		c.removeStream(streamID)
		return nil, err
	}

	return stream, nil
}

// Close 关闭会话
func (c *MuxClient) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.closeCh)

	// 关闭所有流
	for _, stream := range c.streams {
		stream.close()
	}
	c.streams = make(map[uint16]*MuxClientStream)
	c.mu.Unlock()

	return c.conn.Close()
}

// readLoop 读取循环
func (c *MuxClient) readLoop() {
	defer c.Close()

	for {
		frame, err := DecodeMuxFrame(c.conn)
		if err != nil {
			return
		}

		c.handleFrame(frame)
	}
}

// handleFrame 处理帧
func (c *MuxClient) handleFrame(frame *MuxFrame) {
	switch frame.Type {
	case MuxFrameData:
		c.handleData(frame)
	case MuxFrameClose:
		c.handleClose(frame)
	case MuxFramePong:
		// 心跳响应，忽略
	case MuxFrameReset:
		c.handleReset(frame)
	}
}

// handleData 处理数据
func (c *MuxClient) handleData(frame *MuxFrame) {
	c.mu.RLock()
	stream, exists := c.streams[frame.StreamID]
	c.mu.RUnlock()

	if exists && len(frame.Payload) > 0 {
		stream.receiveData(frame.Payload)
	}
}

// handleClose 处理关闭
func (c *MuxClient) handleClose(frame *MuxFrame) {
	c.mu.Lock()
	stream, exists := c.streams[frame.StreamID]
	if exists {
		delete(c.streams, frame.StreamID)
	}
	c.mu.Unlock()

	if exists {
		stream.close()
	}
}

// handleReset 处理重置
func (c *MuxClient) handleReset(frame *MuxFrame) {
	c.handleClose(frame)
}

// writeFrame 写入帧 (线程安全)
func (c *MuxClient) writeFrame(frame *MuxFrame) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	data := EncodeMuxFrame(frame)
	_, err := c.conn.Write(data)
	return err
}

// removeStream 移除流
func (c *MuxClient) removeStream(streamID uint16) {
	c.mu.Lock()
	delete(c.streams, streamID)
	c.mu.Unlock()
}

// keepAlive 心跳保活
func (c *MuxClient) keepAlive() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			frame := &MuxFrame{
				Type:     MuxFramePing,
				StreamID: 0,
			}
			c.writeFrame(frame)
		case <-c.closeCh:
			return
		}
	}
}

// MuxClientStream Mux 客户端流
type MuxClientStream struct {
	client     *MuxClient
	streamID   uint16
	targetAddr string
	readBuf    chan []byte
	// pending 是上一次 Read 没取完的残留字节，只被 Read 自己访问。
	//
	// 🔥 P-Box 修复(字节流乱序 + 丢数据): 原实现把没读完的尾巴用
	// `s.readBuf <- data[n:]` 放回 channel —— 这是个 FIFO，尾巴被排到了【已经在队列里
	// 的后续帧之后】，字节流直接乱序；channel 满时还会走 default 把它整段丢掉。
	// TCP 之上的乱序/丢字节不会被上层察觉，表现为下载校验失败、页面乱码。
	pending   []byte
	done      chan struct{}
	closeOnce sync.Once
	closed    bool
	mu        sync.Mutex
}

// newMuxClientStream 创建流
func newMuxClientStream(client *MuxClient, streamID uint16, targetAddr string) *MuxClientStream {
	return &MuxClientStream{
		client:     client,
		streamID:   streamID,
		targetAddr: targetAddr,
		readBuf:    make(chan []byte, 256),
		done:       make(chan struct{}),
	}
}

// Read 读取数据
func (s *MuxClientStream) Read(b []byte) (int, error) {
	if len(s.pending) > 0 {
		n := copy(b, s.pending)
		s.pending = s.pending[n:]
		return n, nil
	}

	select {
	case data := <-s.readBuf:
		n := copy(b, data)
		if n < len(data) {
			s.pending = data[n:]
		}
		return n, nil
	case <-s.done:
		// 关闭前可能还有已入队的数据，先读完再报 EOF，避免丢尾包。
		select {
		case data := <-s.readBuf:
			n := copy(b, data)
			if n < len(data) {
				s.pending = data[n:]
			}
			return n, nil
		default:
			return 0, io.EOF
		}
	}
}

// Write 写入数据
func (s *MuxClientStream) Write(b []byte) (int, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	s.mu.Unlock()

	// 分片发送大数据
	offset := 0
	for offset < len(b) {
		end := offset + MuxMaxPayloadLen
		if end > len(b) {
			end = len(b)
		}

		frame := &MuxFrame{
			Type:     MuxFrameData,
			StreamID: s.streamID,
			Payload:  b[offset:end],
		}
		if err := s.client.writeFrame(frame); err != nil {
			return offset, err
		}
		offset = end
	}

	return len(b), nil
}

// Close 关闭流
func (s *MuxClientStream) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	// 发送关闭帧
	frame := &MuxFrame{
		Type:     MuxFrameClose,
		StreamID: s.streamID,
	}
	s.client.writeFrame(frame)

	// 从会话中移除
	s.client.removeStream(s.streamID)

	s.closeOnce.Do(func() {
		close(s.done)
	})
	return nil
}

// receiveData 接收数据
//
// 🔥 P-Box 修复(丢帧): 原实现在 channel 满时只等 100ms 就放弃，直接丢掉这一帧 ——
// 下行速率略高于应用消费速率就会静默损坏字节流。现在阻塞投递把背压传导回 TCP 窗口，
// 只有读端长时间完全停滞才放弃，且那时直接关闭该流而不是继续喂损坏的数据。
func (s *MuxClientStream) receiveData(data []byte) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	// 复制数据
	dataCopy := make([]byte, len(data))
	copy(dataCopy, data)

	select {
	case s.readBuf <- dataCopy:
		return
	case <-s.done:
		return
	default:
	}

	timer := time.NewTimer(muxDeliverTimeout)
	defer timer.Stop()
	select {
	case s.readBuf <- dataCopy:
	case <-s.done:
	case <-timer.C:
		s.close()
	}
}

// close 内部关闭。readBuf 永不 close（多方都可能触发关闭，close channel 的所有权
// 无法安全界定），统一用 done 表达生命周期。
func (s *MuxClientStream) close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.closeOnce.Do(func() {
		close(s.done)
	})
}

// LocalAddr 本地地址
func (s *MuxClientStream) LocalAddr() net.Addr {
	return s.client.conn.LocalAddr()
}

// RemoteAddr 远程地址
func (s *MuxClientStream) RemoteAddr() net.Addr {
	return s.client.conn.RemoteAddr()
}

// 实现 net.Conn 接口
func (s *MuxClientStream) SetDeadline(t time.Time) error      { return nil }
func (s *MuxClientStream) SetReadDeadline(t time.Time) error  { return nil }
func (s *MuxClientStream) SetWriteDeadline(t time.Time) error { return nil }

var _ net.Conn = (*MuxClientStream)(nil)
