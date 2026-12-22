package group

// 🔥 P-Box: 负载均衡连接处理 (TCP/UDP 拨号 + 并发竞速 + 重试)
// 从 loadbalance.go 拆分，保持单文件 ≤600 行

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/interrupt"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func (lb *LoadBalance) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	// 并发竞速模式
	lb.access.RLock()
	concurrent := lb.strategy == StrategyConcurrent
	lb.access.RUnlock()
	if concurrent {
		// 🔥 P-Box 优化: 竞速结果缓存，避免每次连接都竞速浪费 N-1 倍资源
		lb.access.RLock()
		winner := lb.concurrentWinner
		winnerTime := lb.concurrentWinnerTime
		cacheTTL := lb.concurrentCacheTTL
		lb.access.RUnlock()

		if cacheTTL <= 0 {
			cacheTTL = 30 * time.Second // 默认 30 秒缓存
		}

		// 如果缓存有效，直接使用上次胜出的节点
		if winner != nil && time.Since(winnerTime) < cacheTTL {
			idx := lb.incrementConnectionCount(winner)
			conn, err := winner.DialContext(ctx, network, destination)
			if err == nil {
				lb.markHealthy(winner)
				return lb.wrapConnWithCount(conn, idx, ctx), nil
			}
			// 缓存节点失败，清除缓存并重新竞速
			lb.decrementConnectionCount(idx)
			lb.markUnhealthy(winner, err)
			lb.access.Lock()
			lb.concurrentWinner = nil
			lb.access.Unlock()
		}

		return lb.dialConcurrent(ctx, network, destination)
	}

	outbound := lb.selectOutboundWithDest(network, destination)
	if outbound == nil {
		return nil, E.New("no available outbound")
	}

	// 增加连接计数
	idx := lb.incrementConnectionCount(outbound)

	conn, err := outbound.DialContext(ctx, network, destination)
	if err != nil {
		lb.decrementConnectionCount(idx)
		lb.markUnhealthy(outbound, err)
		return lb.retryWithOtherOutbound(ctx, network, destination, outbound)
	}

	lb.markHealthy(outbound)
	return lb.wrapConnWithCount(conn, idx, ctx), nil
}

// dialConcurrent 并发竞速拨号
// [修复] 改进资源管理，防止 goroutine 泄漏
func (lb *LoadBalance) dialConcurrent(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	nodes := lb.selectConcurrentNodes(network)
	if len(nodes) == 0 {
		return nil, E.New("no available outbound")
	}

	if len(nodes) == 1 {
		idx := lb.incrementConnectionCount(nodes[0])
		conn, err := nodes[0].DialContext(ctx, network, destination)
		if err != nil {
			lb.decrementConnectionCount(idx)
			return nil, err
		}
		return lb.wrapConnWithCount(conn, idx, ctx), nil
	}

	lb.logger.Debug("concurrent dial with ", len(nodes), " nodes")

	type dialResult struct {
		conn     net.Conn
		outbound adapter.Outbound
		idx      int
		err      error
	}

	dialCtx, cancel := context.WithCancel(ctx)
	resultCh := make(chan dialResult, len(nodes))

	var wg sync.WaitGroup
	wg.Add(len(nodes))

	for i, node := range nodes {
		go func(idx int, outbound adapter.Outbound) {
			defer wg.Done()
			// 🔥 P-Box 魔改: 添加 panic recovery 防止并发拨号崩溃
			defer func() {
				if r := recover(); r != nil {
					select {
					case resultCh <- dialResult{outbound: outbound, idx: idx, err: E.New("dial panic: ", r)}:
					case <-dialCtx.Done():
					}
				}
			}()
			conn, err := outbound.DialContext(dialCtx, network, destination)
			select {
			case resultCh <- dialResult{conn: conn, outbound: outbound, idx: idx, err: err}:
			case <-dialCtx.Done():
				// context 已取消，关闭连接防止泄漏
				if conn != nil {
					conn.Close()
				}
			}
		}(i, node)
	}

	// 确保所有 goroutine 完成后关闭 channel
	go func() {
		wg.Wait()
		close(resultCh)
	}()

	var firstSuccess *dialResult
	var errors []error

	for result := range resultCh {
		if result.err != nil {
			errors = append(errors, result.err)
			lb.markUnhealthy(result.outbound, result.err)
			continue
		}

		if firstSuccess == nil {
			firstSuccess = &dialResult{
				conn:     result.conn,
				outbound: result.outbound,
				idx:      result.idx,
			}
			lb.markHealthy(result.outbound)
			cancel() // 取消其他正在进行的拨号
		} else {
			result.conn.Close()
		}
	}

	cancel() // 确保 cancel 被调用

	if firstSuccess == nil {
		return nil, E.New("all concurrent dials failed: ", errors)
	}

	lb.logger.Info("concurrent dial success via ", firstSuccess.outbound.Tag())

	// 🔥 P-Box 优化: 缓存竞速胜出的节点，后续连接直接使用
	lb.access.Lock()
	lb.concurrentWinner = firstSuccess.outbound
	lb.concurrentWinnerTime = time.Now()
	lb.access.Unlock()

	idx := lb.incrementConnectionCount(firstSuccess.outbound)
	return lb.wrapConnWithCount(firstSuccess.conn, idx, ctx), nil
}

// countedConn 包装连接以在关闭时执行回调，同时统计带宽
type countedConn struct {
	net.Conn
	onClose        func()
	closeOnce      sync.Once
	bandwidthBytes *atomic.Int64 // 🔥 P-Box: 指向 lb.bandwidthBytes[idx]，nil 表示不统计
}

func (c *countedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && c.bandwidthBytes != nil {
		c.bandwidthBytes.Add(int64(n))
	}
	return n, err
}

func (c *countedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 && c.bandwidthBytes != nil {
		c.bandwidthBytes.Add(int64(n))
	}
	return n, err
}

func (c *countedConn) Close() error {
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return c.Conn.Close()
}

// countedPacketConn UDP 连接计数包装器，同时统计带宽
type countedPacketConn struct {
	net.PacketConn
	onClose        func()
	closeOnce      sync.Once
	bandwidthBytes *atomic.Int64 // 🔥 P-Box: 指向 lb.bandwidthBytes[idx]，nil 表示不统计
}

func (c *countedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(b)
	if n > 0 && c.bandwidthBytes != nil {
		c.bandwidthBytes.Add(int64(n))
	}
	return n, addr, err
}

func (c *countedPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(b, addr)
	if n > 0 && c.bandwidthBytes != nil {
		c.bandwidthBytes.Add(int64(n))
	}
	return n, err
}

func (c *countedPacketConn) Close() error {
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return c.PacketConn.Close()
}

// [修复] ListenPacket 添加连接计数
func (lb *LoadBalance) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	// 🔥 P-Box: concurrent 策略 UDP 竞速 — 与 TCP 一致
	lb.access.RLock()
	concurrent := lb.strategy == StrategyConcurrent
	lb.access.RUnlock()
	if concurrent {
		return lb.listenPacketConcurrent(ctx, destination)
	}

	outbound := lb.selectOutboundWithDest(N.NetworkUDP, destination)
	if outbound == nil {
		return nil, E.New("no available outbound")
	}

	// 增加连接计数
	idx := lb.incrementConnectionCount(outbound)

	conn, err := outbound.ListenPacket(ctx, destination)
	if err != nil {
		lb.decrementConnectionCount(idx)
		lb.markUnhealthy(outbound, err)
		return nil, err
	}

	lb.markHealthy(outbound)

	// 🔥 P-Box 魔改: 检查是否是受保护的连接（如 DNS）
	var wrappedPacketConn net.PacketConn
	if interrupt.IsProtectedConnectionFromContext(ctx) {
		wrappedPacketConn = lb.interruptGroup.NewProtectedPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx))
	} else {
		wrappedPacketConn = lb.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx))
	}

	// 🔥 P-Box: bandwidth 策略时传递字节计数器
	bwBytes := lb.bandwidthCounter(idx)

	// 包装连接
	wrappedConn := &countedPacketConn{
		PacketConn: wrappedPacketConn,
		onClose: func() {
			lb.decrementConnectionCount(idx)
		},
		bandwidthBytes: bwBytes,
	}
	return wrappedConn, nil
}

// 🔥 P-Box: listenPacketConcurrent 并发竞速 UDP 连接
// 同时向所有健康节点发起 ListenPacket，最先成功的胜出，其余取消
// [P0-1 修复] 全部失败时快速返回错误，不阻塞等 ctx.Done
// [P0-2 修复] 用 WaitGroup 替代 close(losers)，避免 send on closed channel panic
func (lb *LoadBalance) listenPacketConcurrent(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	lb.access.RLock()
	candidates := make([]adapter.Outbound, len(lb.healthyOutbounds))
	copy(candidates, lb.healthyOutbounds)
	lb.access.RUnlock()

	if len(candidates) == 0 {
		return nil, E.New("no available outbound")
	}

	type result struct {
		conn     net.PacketConn
		outbound adapter.Outbound
		idx      int
	}
	winCh := make(chan result, 1)
	allFailedCh := make(chan struct{})
	losers := make(chan net.PacketConn, len(candidates))

	raceCtx, raceCancel := context.WithCancel(ctx)

	var failCount atomic.Int32
	var wg sync.WaitGroup
	wg.Add(len(candidates))

	for _, ob := range candidates {
		ob := ob
		idx := lb.incrementConnectionCount(ob)
		go func() {
			defer wg.Done()
			conn, err := ob.ListenPacket(raceCtx, destination)
			if err != nil {
				lb.decrementConnectionCount(idx)
				lb.markUnhealthy(ob, err)
				// [P0-1] 全部失败时通知主 goroutine
				if int(failCount.Add(1)) == len(candidates) {
					close(allFailedCh)
				}
				return
			}
			lb.markHealthy(ob)
			select {
			case winCh <- result{conn: conn, outbound: ob, idx: idx}:
				// 竞速胜出
			default:
				// 已有胜出者，放入 losers 等待清理
				losers <- conn
				lb.decrementConnectionCount(idx)
			}
		}()
	}

	select {
	case winner := <-winCh:
		raceCancel()
		// [P0-2] 等待所有 goroutine 退出后安全清理 losers
		go func() {
			wg.Wait()
			close(losers)
			for c := range losers {
				c.Close()
			}
		}()

		var wrappedPacketConn net.PacketConn
		if interrupt.IsProtectedConnectionFromContext(ctx) {
			wrappedPacketConn = lb.interruptGroup.NewProtectedPacketConn(winner.conn, interrupt.IsExternalConnectionFromContext(ctx))
		} else {
			wrappedPacketConn = lb.interruptGroup.NewPacketConn(winner.conn, interrupt.IsExternalConnectionFromContext(ctx))
		}

		bwBytes := lb.bandwidthCounter(winner.idx)

		return &countedPacketConn{
			PacketConn: wrappedPacketConn,
			onClose: func() {
				lb.decrementConnectionCount(winner.idx)
			},
			bandwidthBytes: bwBytes,
		}, nil

	case <-allFailedCh:
		// [P0-1] 所有节点失败，快速返回
		raceCancel()
		return nil, E.New("all outbounds failed in concurrent race")

	case <-ctx.Done():
		raceCancel()
		return nil, ctx.Err()
	}
}

// [修复] retryWithOtherOutbound 添加连接计数管理
func (lb *LoadBalance) retryWithOtherOutbound(ctx context.Context, network string, destination M.Socksaddr, excludeOutbound adapter.Outbound) (net.Conn, error) {
	lb.access.RLock()
	healthyNodes := lb.getHealthyNodesForNetwork(network)
	lb.access.RUnlock()

	for _, outbound := range healthyNodes {
		if outbound == excludeOutbound {
			continue
		}

		// 增加连接计数
		idx := lb.incrementConnectionCount(outbound)

		conn, err := outbound.DialContext(ctx, network, destination)
		if err == nil {
			lb.markHealthy(outbound)
			return lb.wrapConnWithCount(conn, idx, ctx), nil
		}

		// 连接失败，减少计数
		lb.decrementConnectionCount(idx)
		lb.markUnhealthy(outbound, err)
	}

	return nil, E.New("all outbounds failed")
}
