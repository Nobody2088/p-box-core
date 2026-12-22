package starpass

import (
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/option"
)

// Chameleon 客户端 Chameleon 伪装器
type Chameleon struct {
	config       *option.ChameleonOptions
	mu           sync.RWMutex
	currentIndex int
	behavior     *BrowserBehavior
}

// NewChameleon 创建 Chameleon 伪装器
func NewChameleon(config *option.ChameleonOptions) *Chameleon {
	if config == nil {
		return nil
	}

	c := &Chameleon{
		config:   config,
		behavior: NewBrowserBehavior(config.BehaviorProfile),
	}

	return c
}

// SelectTarget 选择伪装目标
func (c *Chameleon) SelectTarget() string {
	if c == nil || c.config == nil {
		return ""
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.config.Targets) == 0 {
		return ""
	}

	if c.config.Dynamic {
		// 随机选择
		idx := secureRandInt(len(c.config.Targets))
		return c.config.Targets[idx]
	}

	// 轮询选择
	target := c.config.Targets[c.currentIndex]
	c.currentIndex = (c.currentIndex + 1) % len(c.config.Targets)
	return target
}

// ApplyJitter 应用时间扰动
func (c *Chameleon) ApplyJitter() {
	if c == nil || c.config == nil || !c.config.TimingJitter {
		return
	}

	minMs := c.config.MinJitterMs
	maxMs := c.config.MaxJitterMs
	if minMs <= 0 {
		minMs = 10
	}
	if maxMs <= minMs {
		maxMs = minMs + 100
	}

	jitter := minMs + secureRandInt(maxMs-minMs)
	time.Sleep(time.Duration(jitter) * time.Millisecond)
}

// GetBehavior 获取浏览器行为模拟器
func (c *Chameleon) GetBehavior() *BrowserBehavior {
	if c == nil {
		return nil
	}
	return c.behavior
}

// BrowserBehavior 浏览器行为模拟
type BrowserBehavior struct {
	profile     string
	packetSizes []int
	intervals   []time.Duration
}

// NewBrowserBehavior 创建浏览器行为模拟器
func NewBrowserBehavior(profile string) *BrowserBehavior {
	if profile == "" || profile == "random" {
		profiles := []string{"chrome", "firefox", "safari", "edge"}
		profile = profiles[secureRandInt(len(profiles))]
	}

	b := &BrowserBehavior{profile: profile}
	b.initProfile()
	return b
}

// initProfile 初始化浏览器特征
func (b *BrowserBehavior) initProfile() {
	switch b.profile {
	case "chrome":
		b.packetSizes = []int{517, 1460, 1460, 1460, 31, 1460, 1460}
		b.intervals = []time.Duration{
			5 * time.Millisecond,
			2 * time.Millisecond,
			1 * time.Millisecond,
			3 * time.Millisecond,
		}
	case "firefox":
		b.packetSizes = []int{583, 1460, 1460, 27, 1460, 1460, 1460}
		b.intervals = []time.Duration{
			8 * time.Millisecond,
			3 * time.Millisecond,
			2 * time.Millisecond,
			4 * time.Millisecond,
		}
	case "safari":
		b.packetSizes = []int{491, 1460, 1460, 1460, 45, 1460}
		b.intervals = []time.Duration{
			6 * time.Millisecond,
			2 * time.Millisecond,
			2 * time.Millisecond,
			5 * time.Millisecond,
		}
	case "edge":
		b.packetSizes = []int{521, 1460, 1460, 1460, 33, 1460, 1460}
		b.intervals = []time.Duration{
			5 * time.Millisecond,
			2 * time.Millisecond,
			1 * time.Millisecond,
			3 * time.Millisecond,
		}
	default:
		b.packetSizes = []int{517, 1460, 1460, 1460}
		b.intervals = []time.Duration{5 * time.Millisecond}
	}
}

// GetPacketSize 获取模拟的数据包大小
func (b *BrowserBehavior) GetPacketSize(index int) int {
	if b == nil || len(b.packetSizes) == 0 {
		return 1460
	}
	base := b.packetSizes[index%len(b.packetSizes)]
	variance := base / 10
	if variance > 0 {
		base += secureRandInt(variance*2) - variance
	}
	return base
}

// GetInterval 获取模拟的发送间隔
func (b *BrowserBehavior) GetInterval(index int) time.Duration {
	if b == nil || len(b.intervals) == 0 {
		return 5 * time.Millisecond
	}
	base := b.intervals[index%len(b.intervals)]
	variance := base / 4
	if variance > 0 {
		jitter := time.Duration(secureRandInt(int(variance)*2)) - variance
		base += jitter
	}
	if base < time.Millisecond {
		base = time.Millisecond
	}
	return base
}

// ChameleonConn 带 Chameleon 伪装的连接
type ChameleonConn struct {
	net.Conn
	chameleon  *Chameleon
	writeCount int
	readCount  int
	startTime  time.Time // 连接开始时间
	mu         sync.Mutex
}

// NewChameleonConn 创建 Chameleon 连接
func NewChameleonConn(conn net.Conn, chameleon *Chameleon) net.Conn {
	if chameleon == nil || chameleon.config == nil || !chameleon.config.Enabled {
		return conn
	}
	return &ChameleonConn{
		Conn:      conn,
		chameleon: chameleon,
		startTime: time.Now(),
	}
}

// Write 写入数据，应用行为模拟
// 扩展保护范围：保护前15个包或连接建立后10秒内的所有包
func (c *ChameleonConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	writeCount := c.writeCount
	c.writeCount++
	startTime := c.startTime
	c.mu.Unlock()

	// 扩展保护范围：
	// 1. 前15个包 (无论大小)
	// 2. 或连接建立后10秒内
	// 这确保了视频流等长连接在建立初期也受到保护
	isProtected := writeCount < 15 || time.Since(startTime) < 10*time.Second

	if isProtected {
		// 应用时间扰动
		// 首包加大扰动，后续包减小扰动以避免影响性能
		if writeCount == 0 {
			c.chameleon.ApplyJitter()
		} else if writeCount < 5 {
			// 前5包应用较小的扰动
			c.applySmallJitter()
		}

		// 小包 (<600字节) 额外应用间隔模拟
		if len(b) < 600 && writeCount < 10 {
			behavior := c.chameleon.GetBehavior()
			if behavior != nil {
				interval := behavior.GetInterval(writeCount)
				time.Sleep(interval)
			}
		}
	}

	return c.Conn.Write(b)
}

// applySmallJitter 应用较小的时间扰动 (1-20ms)
func (c *ChameleonConn) applySmallJitter() {
	jitter := 1 + secureRandInt(20)
	time.Sleep(time.Duration(jitter) * time.Millisecond)
}

// Read 读取数据
func (c *ChameleonConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	c.readCount++
	c.mu.Unlock()

	return c.Conn.Read(b)
}
