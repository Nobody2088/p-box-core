package starpass

import (
	crand "crypto/rand"
	"encoding/binary"
	"io"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
)

// TurboConn - Naive 兼容高性能连接包装器
// 使用状态机处理读取，避免 io.ReadFull 阻塞
//
// 特点：
// 1. 仅前 8 包添加 padding（与 Naive 一致）
// 2. padding 大小 0-255 字节（比 Vision 的 200-1000 小得多）
// 3. 使用 math/rand（比 crypto/rand 快约 100 倍）
// 4. 第 9 包开始完全直传
// 5. 使用状态机处理部分读取，避免阻塞

const (
	// 与 Naive 一致：前 8 包加 padding
	turboFirstPaddings = 8
	// 内部缓冲区大小
	turboReadBufSize = 64 * 1024
)

// 读取状态
type turboReadState int

const (
	statePayloadLen1 turboReadState = iota // 读取 payload 长度第1字节
	statePayloadLen2                       // 读取 payload 长度第2字节
	statePaddingLen                        // 读取 padding 长度
	statePayload                           // 读取 payload 数据
	statePadding                           // 跳过 padding
)

// 全局缓冲池 - 减少内存分配和 GC 压力
var turboBufPool = sync.Pool{
	New: func() interface{} {
		buf := make([]byte, turboReadBufSize)
		return &buf
	},
}

// TurboConn Naive 兼容的高性能连接包装器
type TurboConn struct {
	net.Conn

	// 读写帧计数
	readFrames  int32
	writeFrames int32

	// 状态机
	state          turboReadState
	payloadLen     int
	paddingLen     int
	payloadRead    int
	paddingSkipped int

	// 输出缓冲区（解析后的 payload）
	outBuf    []byte
	outBufPos int
	outBufLen int

	readMu sync.Mutex
}

// NewTurboConn 创建 Turbo 连接
func NewTurboConn(conn net.Conn) *TurboConn {
	return &TurboConn{
		Conn:  conn,
		state: statePayloadLen1,
	}
}

// Read 高性能读取 - 使用状态机处理部分数据
func (c *TurboConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	// 先消耗输出缓冲区
	if c.outBufLen > c.outBufPos {
		n := copy(p, c.outBuf[c.outBufPos:c.outBufLen])
		c.outBufPos += n
		if c.outBufPos >= c.outBufLen {
			c.outBuf = nil
			c.outBufPos = 0
			c.outBufLen = 0
		}
		return n, nil
	}

	// 直传模式 - 零开销
	if atomic.LoadInt32(&c.readFrames) >= turboFirstPaddings {
		return c.Conn.Read(p)
	}

	// 使用状态机读取和解析
	return c.readWithStateMachine(p)
}

// readWithStateMachine 使用状态机读取数据
func (c *TurboConn) readWithStateMachine(userBuf []byte) (int, error) {
	// 获取临时缓冲区
	bufPtr := turboBufPool.Get().(*[]byte)
	readBuf := *bufPtr
	defer turboBufPool.Put(bufPtr)

	// 输出缓冲区
	outBuf := make([]byte, len(userBuf))
	outPos := 0

	for {
		// 检查是否已进入直传模式
		if atomic.LoadInt32(&c.readFrames) >= turboFirstPaddings {
			// 直传模式，直接读取剩余数据
			if outPos > 0 {
				// 先返回已解析的数据
				copy(userBuf, outBuf[:outPos])
				return outPos, nil
			}
			return c.Conn.Read(userBuf)
		}

		// 从底层连接读取数据
		n, err := c.Conn.Read(readBuf)
		if err != nil {
			if outPos > 0 {
				// 有数据先返回
				copy(userBuf, outBuf[:outPos])
				return outPos, nil
			}
			return 0, err
		}

		// 使用状态机处理读取的数据
		pos := 0
		for pos < n {
			switch c.state {
			case statePayloadLen1:
				c.payloadLen = int(readBuf[pos]) << 8
				pos++
				c.state = statePayloadLen2

			case statePayloadLen2:
				c.payloadLen |= int(readBuf[pos])
				pos++
				c.state = statePaddingLen

			case statePaddingLen:
				c.paddingLen = int(readBuf[pos])
				pos++
				c.payloadRead = 0
				c.paddingSkipped = 0
				c.state = statePayload

			case statePayload:
				remaining := c.payloadLen - c.payloadRead
				available := n - pos
				copySize := remaining
				if copySize > available {
					copySize = available
				}
				// 复制到输出缓冲区
				if outPos+copySize <= len(outBuf) {
					copy(outBuf[outPos:], readBuf[pos:pos+copySize])
					outPos += copySize
				} else {
					// 输出缓冲区满了，保存剩余数据
					if c.outBuf == nil {
						c.outBuf = make([]byte, turboReadBufSize)
					}
					copy(c.outBuf[c.outBufLen:], readBuf[pos:pos+copySize])
					c.outBufLen += copySize
				}
				c.payloadRead += copySize
				pos += copySize
				if c.payloadRead >= c.payloadLen {
					c.state = statePadding
				}

			case statePadding:
				remaining := c.paddingLen - c.paddingSkipped
				available := n - pos
				skipSize := remaining
				if skipSize > available {
					skipSize = available
				}
				c.paddingSkipped += skipSize
				pos += skipSize
				if c.paddingSkipped >= c.paddingLen {
					// 完成一帧
					atomic.AddInt32(&c.readFrames, 1)
					c.state = statePayloadLen1
				}
			}
		}

		// 如果有数据可返回
		if outPos > 0 {
			copy(userBuf, outBuf[:outPos])
			return outPos, nil
		}
	}
}

// Write 高性能写入
func (c *TurboConn) Write(p []byte) (int, error) {
	// 直传模式 - 零开销
	if atomic.LoadInt32(&c.writeFrames) >= turboFirstPaddings {
		return c.Conn.Write(p)
	}

	// 分块写入（最大 65535 字节）
	var total int
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 65535 {
			chunk = chunk[:65535]
		}
		n, err := c.writeWithPadding(chunk)
		total += n
		if err != nil {
			return total, err
		}
		p = p[len(chunk):]
	}
	return total, nil
}

// writeWithPadding 带 padding 写入
func (c *TurboConn) writeWithPadding(data []byte) (int, error) {
	// 检查是否还需要 padding
	writeFrames := atomic.AddInt32(&c.writeFrames, 1)
	if writeFrames > turboFirstPaddings {
		// 已经超过 8 包，直接写入
		return c.Conn.Write(data)
	}

	// 随机 padding 长度 (0-255)
	paddingSize := rand.Intn(256)

	// 构建带 padding 的数据
	// 格式: [2B 数据长度][1B padding长度][数据][padding]
	needed := 3 + len(data) + paddingSize

	// 使用缓冲池减少 GC
	bufPtr := turboBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer turboBufPool.Put(bufPtr)

	// 如果缓冲区不够大，临时分配
	if needed > len(buf) {
		buf = make([]byte, needed)
	}

	binary.BigEndian.PutUint16(buf[:2], uint16(len(data)))
	buf[2] = byte(paddingSize)
	copy(buf[3:], data)

	// 🔥 P-Box 修复(明文泄漏): 原注释说"padding 内容不重要，已在 buf 中"——但 buf 来自
	// turboBufPool，而这个池同时被 readWithStateMachine 用来暂存【其它连接解密后的下行
	// 数据】。直接把池里的陈旧字节当 padding 发出去，等于把上一位使用者的明文泄漏到线路上
	// （未启用 TLS 时是直接泄漏给任何观察者）。padding 必须是随机字节。
	padding := buf[3+len(data) : needed]
	if _, err := crand.Read(padding); err != nil {
		// 极少发生；退化为清零也比泄漏其它连接的明文安全。
		clear(padding)
	}

	_, err := c.Conn.Write(buf[:needed])
	if err != nil {
		return 0, err
	}

	return len(data), nil
}

// Close 关闭连接
func (c *TurboConn) Close() error {
	return c.Conn.Close()
}

func (c *TurboConn) LocalAddr() net.Addr  { return c.Conn.LocalAddr() }
func (c *TurboConn) RemoteAddr() net.Addr { return c.Conn.RemoteAddr() }

// IsDirect 检查是否在直传模式
func (c *TurboConn) IsDirect() bool {
	return atomic.LoadInt32(&c.readFrames) >= turboFirstPaddings &&
		atomic.LoadInt32(&c.writeFrames) >= turboFirstPaddings
}

// 实现 io.WriterTo 用于高效 io.Copy
var _ io.WriterTo = (*TurboConn)(nil)

func (c *TurboConn) WriteTo(w io.Writer) (int64, error) {
	// 直传模式，尝试使用底层连接的 WriteTo
	if c.IsDirect() {
		if wt, ok := c.Conn.(io.WriterTo); ok {
			return wt.WriteTo(w)
		}
	}

	// 使用大缓冲区
	bufPtr := turboBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer turboBufPool.Put(bufPtr)

	var total int64
	for {
		n, err := c.Read(buf)
		if n > 0 {
			nw, ew := w.Write(buf[:n])
			total += int64(nw)
			if ew != nil {
				return total, ew
			}
		}
		if err != nil {
			if err == io.EOF {
				return total, nil
			}
			return total, err
		}
	}
}

// 实现 io.ReaderFrom 用于高效 io.Copy
var _ io.ReaderFrom = (*TurboConn)(nil)

func (c *TurboConn) ReadFrom(r io.Reader) (int64, error) {
	// 直传模式，尝试使用底层连接的 ReadFrom
	if c.IsDirect() {
		if rf, ok := c.Conn.(io.ReaderFrom); ok {
			return rf.ReadFrom(r)
		}
	}

	// 使用大缓冲区
	bufPtr := turboBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer turboBufPool.Put(bufPtr)

	var total int64
	for {
		n, err := r.Read(buf)
		if n > 0 {
			nw, ew := c.Write(buf[:n])
			total += int64(nw)
			if ew != nil {
				return total, ew
			}
		}
		if err != nil {
			if err == io.EOF {
				return total, nil
			}
			return total, err
		}
	}
}

// Unwrap 返回底层连接
func (c *TurboConn) Unwrap() net.Conn {
	return c.Conn
}
