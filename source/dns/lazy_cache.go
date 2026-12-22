package dns

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	mDNS "github.com/miekg/dns"
)

// LazyCacheConfig Lazy Cache 配置
// P-Box 魔改: 参考 MosDNS lazy_cache 实现
type LazyCacheConfig struct {
	// Enabled 是否启用 Lazy Cache
	Enabled bool
	// LazyTTL 过期后仍可使用的额外时间 (秒)
	// 在此时间内，返回过期缓存的同时后台异步刷新
	LazyTTL int
}

// LazyCacheEntry Lazy Cache 条目
type LazyCacheEntry struct {
	Response      *mDNS.Msg
	StoredAt      time.Time
	ExpiresAt     time.Time // 原始 TTL 过期时间
	LazyExpiresAt time.Time // Lazy TTL 过期时间 (ExpiresAt + LazyTTL)
}

// IsExpired 检查是否已过期 (原始 TTL)
func (e *LazyCacheEntry) IsExpired() bool {
	return time.Now().After(e.ExpiresAt)
}

// IsLazyExpired 检查是否已过 Lazy TTL
func (e *LazyCacheEntry) IsLazyExpired() bool {
	return time.Now().After(e.LazyExpiresAt)
}

// LazyCacheManager Lazy Cache 管理器
type LazyCacheManager struct {
	mu          sync.RWMutex
	config      LazyCacheConfig
	updateGroup *SingleflightGroup // 用于防止刷新风暴
	onUpdate    func(key string)   // 缓存更新回调 (可选)
}

// NewLazyCacheManager 创建 Lazy Cache 管理器
func NewLazyCacheManager(config LazyCacheConfig) *LazyCacheManager {
	return &LazyCacheManager{
		config:      config,
		updateGroup: NewSingleflightGroup(),
	}
}

// SetUpdateCallback 设置缓存更新回调
func (m *LazyCacheManager) SetUpdateCallback(callback func(key string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onUpdate = callback
}

// ShouldLazyUpdate 检查是否需要进行 Lazy 更新
// 返回值: shouldReturn (是否应返回过期缓存), shouldUpdate (是否需要后台更新)
func (m *LazyCacheManager) ShouldLazyUpdate(entry *LazyCacheEntry) (shouldReturn bool, shouldUpdate bool) {
	if entry == nil || !m.config.Enabled {
		return false, false
	}

	now := time.Now()

	// 未过期，正常返回，不需要更新
	if now.Before(entry.ExpiresAt) {
		return true, false
	}

	// 已过期但在 Lazy TTL 内，返回过期缓存，需要后台更新
	if now.Before(entry.LazyExpiresAt) {
		return true, true
	}

	// 完全过期，不应返回
	return false, false
}

// CreateEntry 创建 Lazy Cache 条目
func (m *LazyCacheManager) CreateEntry(response *mDNS.Msg, originalTTL uint32) *LazyCacheEntry {
	now := time.Now()
	expiresAt := now.Add(time.Duration(originalTTL) * time.Second)
	lazyExpiresAt := expiresAt.Add(time.Duration(m.config.LazyTTL) * time.Second)

	return &LazyCacheEntry{
		Response:      response.Copy(), // 复制响应，避免并发问题
		StoredAt:      now,
		ExpiresAt:     expiresAt,
		LazyExpiresAt: lazyExpiresAt,
	}
}

// TriggerBackgroundUpdate 触发后台更新
// updateFn 是实际执行更新的函数
// 使用 Singleflight 防止刷新风暴
func (m *LazyCacheManager) TriggerBackgroundUpdate(ctx context.Context, key string, updateFn func() (*mDNS.Msg, error)) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				// P-Box 修复: 不再静默吞 panic，至少输出到 stderr 便于排查
				fmt.Fprintf(os.Stderr, "[WARN] lazy cache background update panic: %v\n", r)
			}
		}()
		// 使用 singleflight 防止同一个 key 的多次刷新
		_, _, _ = m.updateGroup.Do("lazy-update-"+key, func() (*mDNS.Msg, error) {
			// 创建带超时的上下文
			updateCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			// 执行更新
			resp, err := updateFn()
			if err == nil && resp != nil {
				// 更新成功，触发回调
				m.mu.RLock()
				callback := m.onUpdate
				m.mu.RUnlock()
				if callback != nil {
					callback(key)
				}
			}

			// 忽略上下文
			_ = updateCtx

			return resp, err
		})

		// 更新完成后从 singleflight 中移除
		m.updateGroup.Forget("lazy-update-" + key)
	}()
}

// AdjustResponseTTL 调整响应的 TTL
// 对于 Lazy 返回的过期缓存，设置一个较短的 TTL
func (m *LazyCacheManager) AdjustResponseTTL(response *mDNS.Msg, shortTTL uint32) *mDNS.Msg {
	if response == nil {
		return nil
	}

	resp := response.Copy()

	// 调整所有记录的 TTL
	for _, rr := range resp.Answer {
		if rr.Header().Ttl > shortTTL {
			rr.Header().Ttl = shortTTL
		}
	}
	for _, rr := range resp.Ns {
		if rr.Header().Ttl > shortTTL {
			rr.Header().Ttl = shortTTL
		}
	}
	for _, rr := range resp.Extra {
		if rr.Header().Rrtype != mDNS.TypeOPT && rr.Header().Ttl > shortTTL {
			rr.Header().Ttl = shortTTL
		}
	}

	return resp
}

// IsEnabled 检查 Lazy Cache 是否启用
func (m *LazyCacheManager) IsEnabled() bool {
	return m.config.Enabled
}

// GetLazyTTL 获取 Lazy TTL 配置
func (m *LazyCacheManager) GetLazyTTL() int {
	return m.config.LazyTTL
}
