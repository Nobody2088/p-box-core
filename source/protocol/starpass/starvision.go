package starpass

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net"
	"sync"
	"time"
)

// StarVision 智能流控 - 与 starpass-server 的 StarVision 协议兼容
// 使用不同于标准 Vision 的命令常量

// StarVision 命令类型 (与服务端 starvision.go 一致)
const (
	StarVisionCmdPadding  byte = 0x00 // 继续 padding
	StarVisionCmdDirect   byte = 0x01 // 切换直传
	StarVisionCmdSplice   byte = 0x02 // 零拷贝模式
	StarVisionCmdAdaptive byte = 0x03 // 自适应模式
)

// StarVisionConfig 配置
type StarVisionConfig struct {
	MinPadding    int
	MaxPadding    int
	DetectPackets int
}

// DefaultStarVisionConfig 默认配置
func DefaultStarVisionConfig() *StarVisionConfig {
	return &StarVisionConfig{
		MinPadding:    100,
		MaxPadding:    900,
		DetectPackets: 8,
	}
}

// StarVisionMode 流控模式
type StarVisionMode int

const (
	StarVisionModePadding StarVisionMode = iota
	StarVisionModeDirect
	StarVisionModeSplice
	StarVisionModeAdaptive
)

// StarVisionState 状态
//
// 🔥 P-Box 修复(读写状态串用导致数据损坏): 同 VisionConn —— Mode 原本读写共用一份，
// 本端写侧达到 ExitThreshold 切成 Direct 后，读侧也立刻停止解析 padding，而对端仍在
// 按自己的计数发送 [cmd][len][pad][data]，客户端把帧头当成裸数据，静默损坏字节流。
// 现在写侧用 Mode，读侧用 ReaderMode，各自只由自己方向的信号驱动。
type StarVisionState struct {
	sync.Mutex
	// Mode 写侧模式：由本端写计数决定。
	Mode StarVisionMode
	// ReaderMode 读侧模式：只由对端发来的命令字节决定。
	ReaderMode    StarVisionMode
	PacketCount   int
	IsTLS13       bool
	ExitThreshold int
}

// NewStarVisionState 创建状态
func NewStarVisionState() *StarVisionState {
	exitThreshold := VisionExitMinPackets + secureRandInt(VisionExitMaxPackets-VisionExitMinPackets+1)
	return &StarVisionState{
		Mode:          StarVisionModePadding,
		ReaderMode:    StarVisionModePadding,
		ExitThreshold: exitThreshold,
	}
}

// StarVisionConn StarVision 连接包装
type StarVisionConn struct {
	net.Conn
	config     *StarVisionConfig
	state      *StarVisionState
	readBuf    bytes.Buffer
	writeCount int
	mu         sync.Mutex
	startTime  time.Time
}

// NewStarVisionConn 创建 StarVision 连接
func NewStarVisionConn(conn net.Conn, config *StarVisionConfig) *StarVisionConn {
	if config == nil {
		config = DefaultStarVisionConfig()
	}
	return &StarVisionConn{
		Conn:      conn,
		config:    config,
		state:     NewStarVisionState(),
		startTime: time.Now(),
	}
}

// Read 读取数据
func (c *StarVisionConn) Read(b []byte) (int, error) {
	// 先检查缓冲区
	if c.readBuf.Len() > 0 {
		return c.readBuf.Read(b)
	}

	// 直传模式（读侧：只由对端发来的命令决定）
	c.state.Lock()
	mode := c.state.ReaderMode
	c.state.Unlock()
	if mode == StarVisionModeDirect || mode == StarVisionModeSplice {
		return c.Conn.Read(b)
	}

	// 读取原始数据
	raw := make([]byte, 16640)
	n, err := c.Conn.Read(raw)
	if err != nil {
		return 0, err
	}

	data := raw[:n]

	// Padding 模式，需要解析
	if mode == StarVisionModePadding && len(data) >= 3 {
		data, err = c.removePadding(data)
		if err != nil {
			return 0, err
		}
	}

	// TLS 检测
	c.detectTLS(data)

	if len(data) <= len(b) {
		copy(b, data)
		return len(data), nil
	}

	copy(b, data[:len(b)])
	c.readBuf.Write(data[len(b):])
	return len(b), nil
}

// removePadding 移除 padding
func (c *StarVisionConn) removePadding(data []byte) ([]byte, error) {
	if len(data) < 3 {
		return data, nil
	}

	cmd := data[0]
	paddingLen := int(binary.BigEndian.Uint16(data[1:3]))

	switch cmd {
	case StarVisionCmdPadding:
		// 继续 padding
		if len(data) < 3+paddingLen {
			return data, nil
		}
		return data[3+paddingLen:], nil

	case StarVisionCmdDirect:
		// 切换到直传模式（只影响读侧：对端声明它不再发 padding）
		c.state.Lock()
		c.state.ReaderMode = StarVisionModeDirect
		c.state.Unlock()
		if len(data) < 3+paddingLen {
			return data, nil
		}
		return data[3+paddingLen:], nil

	case StarVisionCmdSplice:
		// 零拷贝模式
		c.state.Lock()
		c.state.ReaderMode = StarVisionModeSplice
		c.state.Unlock()
		if len(data) < 3+paddingLen {
			return data, nil
		}
		return data[3+paddingLen:], nil

	case StarVisionCmdAdaptive:
		// 自适应模式
		c.state.Lock()
		c.state.ReaderMode = StarVisionModeAdaptive
		c.state.Unlock()
		if len(data) < 3+paddingLen {
			return data, nil
		}
		return data[3+paddingLen:], nil

	default:
		// 未知命令，可能不是 StarVision 数据
		return data, nil
	}
}

// detectTLS 检测 TLS 1.3
func (c *StarVisionConn) detectTLS(data []byte) {
	if len(data) < 5 {
		return
	}

	recordType := data[0]
	version := binary.BigEndian.Uint16(data[1:3])

	// TLS 1.3 Application Data
	if recordType == 0x17 && version == 0x0303 {
		c.state.Lock()
		c.state.IsTLS13 = true
		c.state.Unlock()
	}
}

// Write 写入数据
func (c *StarVisionConn) Write(b []byte) (int, error) {
	c.state.Lock()
	mode := c.state.Mode
	c.state.Unlock()

	if mode == StarVisionModeDirect || mode == StarVisionModeSplice {
		return c.Conn.Write(b)
	}

	if mode == StarVisionModePadding {
		return c.writeWithPadding(b)
	}

	return c.Conn.Write(b)
}

// writeWithPadding 写入带 padding 的数据
func (c *StarVisionConn) writeWithPadding(data []byte) (int, error) {
	c.mu.Lock()
	c.writeCount++
	writeCount := c.writeCount
	c.mu.Unlock()

	// 计算 padding 长度
	paddingLen := c.calculatePaddingLen(writeCount, len(data))

	// 构建带 padding 的数据
	buf := make([]byte, 3+paddingLen+len(data))

	c.state.Lock()
	exitThreshold := c.state.ExitThreshold
	c.state.Unlock()

	// 决定命令
	var cmd byte
	if writeCount >= exitThreshold {
		cmd = StarVisionCmdDirect // 切换到直传模式
		c.state.Lock()
		c.state.Mode = StarVisionModeDirect
		c.state.Unlock()
	} else {
		cmd = StarVisionCmdPadding
	}

	buf[0] = cmd
	binary.BigEndian.PutUint16(buf[1:3], uint16(paddingLen))
	rand.Read(buf[3 : 3+paddingLen])
	copy(buf[3+paddingLen:], data)

	_, err := c.Conn.Write(buf)
	if err != nil {
		return 0, err
	}

	return len(data), nil
}

// calculatePaddingLen 计算 padding 长度
func (c *StarVisionConn) calculatePaddingLen(packetNum int, dataLen int) int {
	minPad := c.config.MinPadding
	maxPad := c.config.MaxPadding

	// 根据包序号调整
	if packetNum <= 2 {
		minPad = VisionPaddingPhase1Min
		maxPad = VisionPaddingPhase1Max
	} else if packetNum <= 5 {
		minPad = VisionPaddingPhase2Min
		maxPad = VisionPaddingPhase2Max
	} else {
		minPad = VisionPaddingPhase3Min
		maxPad = VisionPaddingPhase3Max
	}

	// 根据数据大小调整
	if dataLen > 1000 {
		minPad = minPad / 2
		maxPad = maxPad / 2
	} else if dataLen < 100 {
		minPad = minPad + 50
		maxPad = maxPad + 100
	}

	if minPad >= maxPad {
		maxPad = minPad + 100
	}

	return minPad + secureRandInt(maxPad-minPad)
}
