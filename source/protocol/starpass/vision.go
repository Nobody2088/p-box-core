package starpass

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"math/big"
	"net"
	"sync"
	"time"
)

// Vision 流控制常量 - 增加随机性范围
const (
	CommandPaddingContinue byte = 0x00
	CommandPaddingEnd      byte = 0x01
	CommandPaddingDirect   byte = 0x02

	TLSRecordTypeApplicationData byte   = 0x17
	TLS12Version                 uint16 = 0x0303

	// 动态 padding 范围 (根据阶段调整)
	VisionPaddingPhase1Min = 200 // 首包: 200-1000
	VisionPaddingPhase1Max = 1000
	VisionPaddingPhase2Min = 100 // 中间包: 100-600
	VisionPaddingPhase2Max = 600
	VisionPaddingPhase3Min = 50 // 后期包: 50-300
	VisionPaddingPhase3Max = 300

	// 随机退出范围 (4-10 包)
	VisionExitMinPackets = 4
	VisionExitMaxPackets = 10

	TLS13MinHeaderLen = 5
	TLS13MaxRecordLen = 16384 + 256
)

// TrafficState 跟踪连接状态
//
// 🔥 P-Box 修复(读写状态串用导致数据损坏): IsPadding / IsDirect 原本读写共用一份。
// 但两个方向的 padding 退出时机是各自独立的 —— 本端按【自己的写计数】达到
// ExitThreshold 就把 IsPadding 置 false，而对端何时停止发 padding 由【它的】计数决定。
// 于是本端写侧一退出，读侧也立刻不再去 padding，而服务端仍在发 [cmd][len][pad][data]，
// 客户端就把整个帧头当成了裸数据 —— 静默的字节流损坏。
// 现在读侧状态只由【收到的】命令字节驱动，写侧状态只由自己的写计数驱动。
type TrafficState struct {
	sync.Mutex
	IsTLS13 bool
	// 写侧：本端是否仍在发送 padding / 是否已转入直传。
	IsPadding bool
	IsDirect  bool
	// 读侧：对端是否仍在发送 padding / 是否已转入直传。
	ReaderIsPadding bool
	ReaderIsDirect  bool
	PacketCount     int
	ExitThreshold   int       // 随机化的退出阈值
	StartTime       time.Time // 连接开始时间
}

// NewTrafficState 创建新的流量状态
func NewTrafficState() *TrafficState {
	// 每个连接随机决定何时退出 padding 阶段 (4-10 包)
	exitThreshold := VisionExitMinPackets + secureRandInt(VisionExitMaxPackets-VisionExitMinPackets+1)
	return &TrafficState{
		IsPadding:       true,
		ReaderIsPadding: true,
		ExitThreshold:   exitThreshold,
		StartTime:       time.Now(),
	}
}

// VisionConn 带 Vision 流控的连接
type VisionConn struct {
	net.Conn
	state      *TrafficState
	readBuf    bytes.Buffer
	writeBuf   bytes.Buffer
	writeCount int
	mu         sync.Mutex
}

// NewVisionConn 创建 Vision 连接
func NewVisionConn(conn net.Conn) *VisionConn {
	return &VisionConn{
		Conn:  conn,
		state: NewTrafficState(),
	}
}

// Read 读取数据，处理 Vision padding
func (c *VisionConn) Read(b []byte) (int, error) {
	// 如果有缓冲数据，先返回
	if c.readBuf.Len() > 0 {
		return c.readBuf.Read(b)
	}

	// 直传模式（读侧状态：只由对端发来的命令字节决定）
	c.state.Lock()
	isDirect := c.state.ReaderIsDirect
	c.state.Unlock()
	if isDirect {
		return c.Conn.Read(b)
	}

	// 读取原始数据
	raw := make([]byte, TLS13MaxRecordLen)
	n, err := c.Conn.Read(raw)
	if err != nil {
		return 0, err
	}

	data := raw[:n]

	// Padding 阶段，解析和去除 padding
	c.state.Lock()
	isPadding := c.state.ReaderIsPadding
	c.state.Unlock()
	if isPadding && len(data) >= 3 {
		data, err = c.removePadding(data)
		if err != nil {
			return 0, err
		}
	}

	// TLS 检测
	c.detectTLS(data)

	// 返回数据
	if len(data) <= len(b) {
		copy(b, data)
		return len(data), nil
	}

	copy(b, data[:len(b)])
	c.readBuf.Write(data[len(b):])
	return len(b), nil
}

// removePadding 去除 padding
func (c *VisionConn) removePadding(data []byte) ([]byte, error) {
	if len(data) < 3 {
		return data, nil
	}

	command := data[0]
	paddingLen := int(binary.BigEndian.Uint16(data[1:3]))

	switch command {
	case CommandPaddingContinue:
		if len(data) < 3+paddingLen {
			return data, nil
		}
		return data[3+paddingLen:], nil

	case CommandPaddingEnd:
		// 只改读侧：对端说"我不再发 padding 了"，与本端何时停止发 padding 无关。
		c.state.Lock()
		c.state.ReaderIsPadding = false
		c.state.Unlock()
		if len(data) < 3+paddingLen {
			return data, nil
		}
		return data[3+paddingLen:], nil

	case CommandPaddingDirect:
		c.state.Lock()
		c.state.ReaderIsPadding = false
		c.state.ReaderIsDirect = true
		c.state.Unlock()
		return data[1:], nil

	default:
		return data, nil
	}
}

// detectTLS 检测 TLS 1.3
func (c *VisionConn) detectTLS(data []byte) {
	if len(data) < TLS13MinHeaderLen {
		return
	}

	recordType := data[0]
	version := binary.BigEndian.Uint16(data[1:3])

	if recordType == TLSRecordTypeApplicationData && version == TLS12Version {
		c.state.Lock()
		c.state.IsTLS13 = true
		c.state.Unlock()
	}
}

// Write 写入数据，添加 Vision padding
func (c *VisionConn) Write(b []byte) (int, error) {
	// 直传模式
	c.state.Lock()
	isDirect := c.state.IsDirect
	isPadding := c.state.IsPadding
	c.state.Unlock()

	if isDirect {
		return c.Conn.Write(b)
	}

	// Padding 阶段
	if isPadding {
		return c.writeWithPadding(b)
	}

	return c.Conn.Write(b)
}

// writeWithPadding 写入带 padding 的数据
func (c *VisionConn) writeWithPadding(data []byte) (int, error) {
	c.mu.Lock()
	c.writeCount++
	writeCount := c.writeCount
	c.mu.Unlock()

	// 动态 padding 长度 - 根据包序号使用不同范围
	paddingLen := c.calculateDynamicPadding(writeCount, len(data))

	// 构建带 padding 的数据
	buf := make([]byte, 3+paddingLen+len(data))

	// 获取退出阈值
	c.state.Lock()
	exitThreshold := c.state.ExitThreshold
	isTLS13 := c.state.IsTLS13
	c.state.Unlock()

	// 决定命令 - 使用随机化阈值
	var command byte
	if writeCount >= exitThreshold {
		if isTLS13 {
			command = CommandPaddingDirect
		} else {
			command = CommandPaddingEnd
		}
		c.state.Lock()
		c.state.IsPadding = false
		if command == CommandPaddingDirect {
			c.state.IsDirect = true
		}
		c.state.Unlock()
	} else {
		command = CommandPaddingContinue
	}

	buf[0] = command
	binary.BigEndian.PutUint16(buf[1:3], uint16(paddingLen))
	rand.Read(buf[3 : 3+paddingLen])
	copy(buf[3+paddingLen:], data)

	_, err := c.Conn.Write(buf)
	if err != nil {
		return 0, err
	}

	return len(data), nil
}

// calculateDynamicPadding 根据包序号和数据大小计算动态 padding
func (c *VisionConn) calculateDynamicPadding(packetNum int, dataLen int) int {
	var minPad, maxPad int

	// 阶段1: 首2包 - 大 padding，模拟 TLS 握手
	if packetNum <= 2 {
		minPad = VisionPaddingPhase1Min
		maxPad = VisionPaddingPhase1Max
	} else if packetNum <= 5 {
		// 阶段2: 3-5包 - 中等 padding
		minPad = VisionPaddingPhase2Min
		maxPad = VisionPaddingPhase2Max
	} else {
		// 阶段3: 6包以后 - 小 padding
		minPad = VisionPaddingPhase3Min
		maxPad = VisionPaddingPhase3Max
	}

	// 根据数据大小调整 - 大数据包用较小 padding
	if dataLen > 1000 {
		minPad = minPad / 2
		maxPad = maxPad / 2
	} else if dataLen < 100 {
		// 小数据包用更多 padding 来隐藏特征
		minPad = minPad + 50
		maxPad = maxPad + 100
	}

	// 确保范围有效
	if minPad >= maxPad {
		maxPad = minPad + 100
	}

	return minPad + secureRandInt(maxPad-minPad)
}

// secureRandInt 使用 crypto/rand 生成安全随机整数
func secureRandInt(max int) int {
	if max <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		// Fallback to simple random
		b := make([]byte, 2)
		rand.Read(b)
		return int(binary.BigEndian.Uint16(b)) % max
	}
	return int(n.Int64())
}

// randInt 兼容旧接口
func randInt(max int) int {
	return secureRandInt(max)
}
