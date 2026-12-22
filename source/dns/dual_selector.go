package dns

import (
	"context"
	"sync"
	"time"

	mDNS "github.com/miekg/dns"
)

// DualStackMode 双栈选择模式
// P-Box 魔改: 参考 MosDNS dual_selector 实现
type DualStackMode string

const (
	// DualStackModeOff 关闭双栈选择
	DualStackModeOff DualStackMode = "off"
	// DualStackModePreferIPv4 优先 IPv4
	DualStackModePreferIPv4 DualStackMode = "prefer_ipv4"
	// DualStackModePreferIPv6 优先 IPv6
	DualStackModePreferIPv6 DualStackMode = "prefer_ipv6"
)

// DualSelector 双栈选择器
// 用于在 IPv4 和 IPv6 之间选择首选地址类型
type DualSelector struct {
	mu            sync.RWMutex
	mode          DualStackMode
	preferCache   map[string]*preferCacheEntry // 缓存域名的首选类型可用性
	cacheSize     int
	cacheTTL      time.Duration
	waitTimeout   time.Duration // 等待首选类型查询结果的超时时间
}

// preferCacheEntry 首选类型缓存条目
type preferCacheEntry struct {
	hasPreferred bool      // 是否有首选类型的记录
	expiresAt    time.Time // 过期时间
}

// DualSelectorConfig 双栈选择器配置
type DualSelectorConfig struct {
	Mode        DualStackMode
	CacheSize   int           // 缓存大小，默认 64*1024
	CacheTTL    time.Duration // 缓存 TTL，默认 1 小时
	WaitTimeout time.Duration // 等待超时，默认 500ms
}

// NewDualSelector 创建双栈选择器
func NewDualSelector(config DualSelectorConfig) *DualSelector {
	if config.CacheSize <= 0 {
		config.CacheSize = 64 * 1024
	}
	if config.CacheTTL <= 0 {
		config.CacheTTL = time.Hour
	}
	if config.WaitTimeout <= 0 {
		config.WaitTimeout = 500 * time.Millisecond
	}
	
	return &DualSelector{
		mode:        config.Mode,
		preferCache: make(map[string]*preferCacheEntry),
		cacheSize:   config.CacheSize,
		cacheTTL:    config.CacheTTL,
		waitTimeout: config.WaitTimeout,
	}
}

// IsEnabled 检查是否启用
func (s *DualSelector) IsEnabled() bool {
	return s.mode != DualStackModeOff
}

// GetMode 获取当前模式
func (s *DualSelector) GetMode() DualStackMode {
	return s.mode
}

// GetPreferredQType 根据模式获取首选查询类型
func (s *DualSelector) GetPreferredQType() uint16 {
	switch s.mode {
	case DualStackModePreferIPv4:
		return mDNS.TypeA
	case DualStackModePreferIPv6:
		return mDNS.TypeAAAA
	default:
		return 0
	}
}

// ShouldBlock 检查是否应该阻止当前查询
// 如果当前查询不是首选类型，且域名已知有首选类型记录，则阻止
func (s *DualSelector) ShouldBlock(domain string, qtype uint16) bool {
	if !s.IsEnabled() {
		return false
	}
	
	preferredType := s.GetPreferredQType()
	if preferredType == 0 || qtype == preferredType {
		return false
	}
	
	// 检查缓存中是否记录了该域名有首选类型
	s.mu.RLock()
	entry, exists := s.preferCache[domain]
	s.mu.RUnlock()
	
	if exists && !time.Now().After(entry.expiresAt) && entry.hasPreferred {
		return true
	}
	
	return false
}

// RecordPreferredResult 记录首选类型查询结果
func (s *DualSelector) RecordPreferredResult(domain string, hasRecords bool) {
	if !s.IsEnabled() {
		return
	}
	
	s.mu.Lock()
	defer s.mu.Unlock()
	
	// 缓存清理 (简单的 LRU 淘汰)
	if len(s.preferCache) >= s.cacheSize {
		// 删除过期条目
		now := time.Now()
		for k, v := range s.preferCache {
			if now.After(v.expiresAt) {
				delete(s.preferCache, k)
			}
		}
		// 如果仍然超出，删除一半
		if len(s.preferCache) >= s.cacheSize {
			count := 0
			for k := range s.preferCache {
				if count >= s.cacheSize/2 {
					break
				}
				delete(s.preferCache, k)
				count++
			}
		}
	}
	
	s.preferCache[domain] = &preferCacheEntry{
		hasPreferred: hasRecords,
		expiresAt:    time.Now().Add(s.cacheTTL),
	}
}

// ProcessQuery 处理 DNS 查询
// 返回值:
//   - shouldBlock: 是否应该阻止该查询并返回空响应
//   - needsPreferredCheck: 是否需要异步检查首选类型
func (s *DualSelector) ProcessQuery(domain string, qtype uint16) (shouldBlock bool, needsPreferredCheck bool) {
	if !s.IsEnabled() {
		return false, false
	}
	
	preferredType := s.GetPreferredQType()
	if preferredType == 0 {
		return false, false
	}
	
	// 如果是首选类型查询，正常处理
	if qtype == preferredType {
		return false, false
	}
	
	// 非首选类型查询，检查是否应该阻止
	s.mu.RLock()
	entry, exists := s.preferCache[domain]
	s.mu.RUnlock()
	
	now := time.Now()
	
	if exists && !now.After(entry.expiresAt) {
		if entry.hasPreferred {
			// 域名有首选类型记录，阻止非首选类型
			return true, false
		}
		// 域名没有首选类型记录，允许通过
		return false, false
	}
	
	// 缓存不存在或已过期，需要检查首选类型
	return false, true
}

// GenerateEmptyResponse 生成空响应
func (s *DualSelector) GenerateEmptyResponse(request *mDNS.Msg) *mDNS.Msg {
	return &mDNS.Msg{
		MsgHdr: mDNS.MsgHdr{
			Id:       request.Id,
			Response: true,
			Opcode:   request.Opcode,
			Rcode:    mDNS.RcodeSuccess,
		},
		Question: request.Question,
	}
}

// HasAnswerRecords 检查响应中是否有指定类型的记录
func HasAnswerRecords(msg *mDNS.Msg, qtype uint16) bool {
	if msg == nil || len(msg.Answer) == 0 {
		return false
	}
	
	for _, rr := range msg.Answer {
		if rr.Header().Rrtype == qtype {
			return true
		}
	}
	return false
}

// DualSelectorResult 异步查询结果
type DualSelectorResult struct {
	Blocked bool      // 是否被阻止
	Msg     *mDNS.Msg // 响应消息 (如果被阻止则为空响应)
}

// AsyncCheckPreferred 异步检查首选类型
// 用于在非首选类型查询时，同时检查首选类型是否可用
func (s *DualSelector) AsyncCheckPreferred(
	ctx context.Context,
	domain string,
	queryFn func(ctx context.Context, qtype uint16) (*mDNS.Msg, error),
) <-chan bool {
	result := make(chan bool, 1)
	
	go func() {
		defer func() {
			if r := recover(); r != nil {
				result <- false
			}
		}()
		
		checkCtx, cancel := context.WithTimeout(ctx, s.waitTimeout)
		defer cancel()
		
		preferredType := s.GetPreferredQType()
		resp, err := queryFn(checkCtx, preferredType)
		
		hasPreferred := err == nil && HasAnswerRecords(resp, preferredType)
		s.RecordPreferredResult(domain, hasPreferred)
		
		result <- hasPreferred
	}()
	
	return result
}
