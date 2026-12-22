package dns

import (
	"context"
	"fmt"
	"strconv"
	"sync"

	"github.com/sagernet/sing-box/adapter"

	mDNS "github.com/miekg/dns"
)

// SingleflightGroup 用于合并相同的 DNS 查询请求
// P-Box 魔改: 参考 MosDNS singleflight 实现
// 当多个 goroutine 同时查询相同域名时，只执行一次实际查询，其他等待结果
type SingleflightGroup struct {
	mu    sync.Mutex
	calls map[string]*sfCall
}

// sfCall 表示一个正在进行中的 DNS 查询
type sfCall struct {
	wg         sync.WaitGroup
	val        *mDNS.Msg
	err        error
	hit, stale bool
	dups       int // 等待该结果的 goroutine 数量
}

// NewSingleflightGroup 创建新的 Singleflight 组
func NewSingleflightGroup() *SingleflightGroup {
	return &SingleflightGroup{
		calls: make(map[string]*sfCall),
	}
}

// Do 执行 DNS 查询，相同 key 的查询只会执行一次
// key 通常是 "domain-qtype-qclass" 的组合
// fn 是实际执行查询的函数
// 返回值: 查询结果, 错误, 是否是共享结果 (true 表示使用了其他 goroutine 的结果)
func (g *SingleflightGroup) Do(key string, fn func() (*mDNS.Msg, error)) (*mDNS.Msg, error, bool) {
	return g.doExchange(context.Background(), key, fn)
}

func (g *SingleflightGroup) doExchange(ctx context.Context, key string, fn func() (*mDNS.Msg, error)) (*mDNS.Msg, error, bool) {
	g.mu.Lock()

	// 检查是否已有相同的查询在进行中
	if c, ok := g.calls[key]; ok {
		c.dups++
		g.mu.Unlock()
		// 等待已有的查询完成
		c.wg.Wait()
		// 复制响应消息，避免多个 goroutine 共用同一个消息
		var resp *mDNS.Msg
		if c.val != nil {
			resp = c.val.Copy()
			if c.hit {
				markCacheAnswer(ctx, resp, c.stale)
			}
		}
		return resp, c.err, true
	}

	// 创建新的查询
	c := &sfCall{}
	c.wg.Add(1)
	g.calls[key] = c
	g.mu.Unlock()

	// 🔥 P-Box 修复: 用 defer 确保 wg.Done 一定被调用，防止 fn() panic 导致死锁
	didPanic := true
	defer func() {
		if didPanic {
			// fn() 发生了 panic，设置错误信息
			c.err = fmt.Errorf("singleflight: fn panicked")
		}
		c.wg.Done()
		// 查询完成后移除
		g.mu.Lock()
		delete(g.calls, key)
		g.mu.Unlock()
	}()

	// 执行实际查询
	c.val, c.err = fn()
	c.hit, c.stale = cacheAnswer(ctx, c.val)
	didPanic = false

	// 🔥 P-Box 修复: leader 也返回副本。c.val 会被 follower 并发 Copy()，
	// 而调用方（TruncateDNSMessage / PackBuffer / 报文 Id 还原）会写同一个 *dns.Msg，
	// 直接返回原件构成读写竞争。
	var resp *mDNS.Msg
	if c.val != nil {
		resp = c.val.Copy()
		if c.hit {
			markCacheAnswer(ctx, resp, c.stale)
		}
	}
	return resp, c.err, false
}

// Forget 立即从组中移除指定 key 的调用
// 用于在某些情况下强制重新查询
func (g *SingleflightGroup) Forget(key string) {
	g.mu.Lock()
	delete(g.calls, key)
	g.mu.Unlock()
}

// DoChan 异步版本的 Do，返回一个 channel
// 适用于需要超时控制的场景
func (g *SingleflightGroup) DoChan(key string, fn func() (*mDNS.Msg, error)) <-chan sfResult {
	ch := make(chan sfResult, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- sfResult{Val: nil, Err: fmt.Errorf("singleflight DoChan: fn panicked: %v", r), Shared: false}
			}
		}()
		val, err, shared := g.Do(key, fn)
		ch <- sfResult{Val: val, Err: err, Shared: shared}
	}()
	return ch
}

// sfResult DoChan 的返回结果
type sfResult struct {
	Val    *mDNS.Msg
	Err    error
	Shared bool
}

// GetQueryKey excludes only the transaction ID. Pack a copy because EDNS
// packing mutates the OPT record, and every caller still owns its message.
func GetQueryKey(message *mDNS.Msg, transport adapter.DNSTransport, options adapter.DNSQueryOptions) string {
	if len(message.Question) != 1 {
		return ""
	}
	query := message.Copy()
	query.Id = 0
	wire, err := query.Pack()
	if err != nil {
		return ""
	}
	var tag, ttl string
	if transport != nil {
		tag = transport.Tag()
	}
	if options.RewriteTTL != nil {
		ttl = strconv.FormatUint(uint64(*options.RewriteTTL), 10)
	}
	return fmt.Sprintf("%q/%d/%d/%t/%t/%s/%d/%s/%t/%t/", tag, options.Strategy, options.LookupStrategy, options.DisableCache, options.DisableOptimisticCache, ttl, options.Timeout, options.ClientSubnet.String(), options.RemoveClientSubnet, options.DisableReverseMapping) + string(wire)
}
