package dns

import (
	"context"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"

	mDNS "github.com/miekg/dns"
)

// 默认最大并发数 (参考 MosDNS)
const defaultMaxConcurrent = 3

// ParallelExchanger 并发 DNS 查询器
// P-Box 魔改: 并发 DNS 查询，同时向多个 DNS 服务器发送查询，返回最快的成功响应
type ParallelExchanger struct {
	transports    []adapter.DNSTransport
	timeout       time.Duration
	maxConcurrent int // 最大并发数 (参考 MosDNS)
	logger        logger.ContextLogger
}

// NewParallelExchanger 创建并发查询器
func NewParallelExchanger(transports []adapter.DNSTransport, timeout time.Duration, logger logger.ContextLogger) *ParallelExchanger {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &ParallelExchanger{
		transports:    transports,
		timeout:       timeout,
		maxConcurrent: defaultMaxConcurrent,
		logger:        logger,
	}
}

// NewParallelExchangerWithLimit 创建带并发限制的并发查询器
func NewParallelExchangerWithLimit(transports []adapter.DNSTransport, timeout time.Duration, maxConcurrent int, logger logger.ContextLogger) *ParallelExchanger {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if maxConcurrent <= 0 {
		maxConcurrent = defaultMaxConcurrent
	}
	return &ParallelExchanger{
		transports:    transports,
		timeout:       timeout,
		maxConcurrent: maxConcurrent,
		logger:        logger,
	}
}

// parallelResult 并发查询结果
type parallelResult struct {
	msg       *mDNS.Msg
	err       error
	transport adapter.DNSTransport
	latency   time.Duration
}

// Exchange 执行并发 DNS 查询，返回第一个成功的响应
// 实现原理：
// 1. 为每个 transport 启动一个 goroutine
// 2. 第一个成功响应（Rcode == RcodeSuccess 且有有效地址）立即返回
// 3. 取消其他未完成的查询
// 4. 如果全部失败，返回合并的错误信息
func (p *ParallelExchanger) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, adapter.DNSTransport, error) {
	if len(p.transports) == 0 {
		return nil, nil, E.New("no DNS transports available")
	}

	// 只有一个 transport，直接查询
	if len(p.transports) == 1 {
		startTime := time.Now()
		msg, err := p.transports[0].Exchange(ctx, message)
		if p.logger != nil && err == nil {
			p.logger.DebugContext(ctx, "DNS query via ", p.transports[0].Tag(), " took ", time.Since(startTime))
		}
		return msg, p.transports[0], err
	}

	// 创建带超时的上下文
	queryCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	// 结果 channel
	results := make(chan parallelResult, len(p.transports))

	// 用于标记已返回，防止 goroutine 泄漏
	returned := make(chan struct{})
	defer close(returned)

	// P-Box 魔改: 计算实际并发数和随机起点 (参考 MosDNS)
	concurrent := p.maxConcurrent
	if concurrent > len(p.transports) {
		concurrent = len(p.transports)
	}
	startIndex := rand.IntN(len(p.transports)) // 随机起点，避免总是使用同一个服务器

	// 并发查询
	var wg sync.WaitGroup
	for i := 0; i < concurrent; i++ {
		transport := p.transports[(startIndex+i)%len(p.transports)]
		wg.Add(1)
		go func(t adapter.DNSTransport) {
			defer wg.Done()
			// 🔥 P-Box 魔改: 添加 panic recovery 防止 DNS 查询崩溃
			defer func() {
				if r := recover(); r != nil {
					select {
					case results <- parallelResult{
						err:       E.New("dns query panic: ", r),
						transport: t,
					}:
					case <-returned:
					case <-queryCtx.Done():
					}
				}
			}()

			startTime := time.Now()
			msg, err := t.Exchange(queryCtx, message)
			latency := time.Since(startTime)

			result := parallelResult{
				msg:       msg,
				err:       err,
				transport: t,
				latency:   latency,
			}

			select {
			case results <- result:
			case <-returned:
				// 主 goroutine 已返回，丢弃结果
			case <-queryCtx.Done():
				// 上下文已取消
			}
		}(transport)
	}

	// 等待结果
	var errors []error
	receivedCount := 0

	for receivedCount < concurrent {
		select {
		case result := <-results:
			receivedCount++

			if result.err != nil {
				errors = append(errors, E.Cause(result.err, "from ", result.transport.Tag()))
				if p.logger != nil {
					p.logger.DebugContext(ctx, "DNS query failed from ", result.transport.Tag(), ": ", result.err)
				}
				continue
			}

			// 检查响应是否有效
			if result.msg == nil {
				errors = append(errors, E.New("nil response from ", result.transport.Tag()))
				continue
			}

			// 检查 Rcode
			if result.msg.Rcode != mDNS.RcodeSuccess {
				errors = append(errors, E.New("rcode ", mDNS.RcodeToString[result.msg.Rcode], " from ", result.transport.Tag()))
				continue
			}

			// 成功！记录日志并返回
			if p.logger != nil {
				p.logger.DebugContext(ctx, "DNS query succeeded from ", result.transport.Tag(), " in ", result.latency)
			}

			// 取消其他查询
			cancel()
			return result.msg, result.transport, nil

		case <-queryCtx.Done():
			// 超时或被取消
			if len(errors) > 0 {
				return nil, nil, E.Errors(errors...)
			}
			return nil, nil, queryCtx.Err()
		}
	}

	// 所有查询都失败了
	if len(errors) > 0 {
		return nil, nil, E.Errors(errors...)
	}
	return nil, nil, E.New("all DNS queries failed")
}

// ExchangeWithFallback 带 Fallback 的并发查询
// 如果主服务器组的响应被污染检测判定为无效，则使用 Fallback 服务器组重新查询
func (p *ParallelExchanger) ExchangeWithFallback(
	ctx context.Context,
	message *mDNS.Msg,
	fallbackTransports []adapter.DNSTransport,
	isPolluted func(msg *mDNS.Msg) bool,
) (*mDNS.Msg, adapter.DNSTransport, error) {
	// 先用主服务器组查询
	msg, transport, err := p.Exchange(ctx, message)
	if err != nil {
		// 主服务器组失败，尝试 Fallback
		if len(fallbackTransports) > 0 {
			if p.logger != nil {
				p.logger.DebugContext(ctx, "primary DNS failed, trying fallback: ", err)
			}
			fallback := NewParallelExchanger(fallbackTransports, p.timeout, p.logger)
			return fallback.Exchange(ctx, message)
		}
		return nil, nil, err
	}

	// 检查是否被污染
	if isPolluted != nil && isPolluted(msg) {
		if p.logger != nil {
			p.logger.DebugContext(ctx, "DNS response from ", transport.Tag(), " detected as polluted, trying fallback")
		}
		if len(fallbackTransports) > 0 {
			fallback := NewParallelExchanger(fallbackTransports, p.timeout, p.logger)
			return fallback.Exchange(ctx, message)
		}
		// 没有 Fallback，仍然返回原响应
	}

	return msg, transport, nil
}
