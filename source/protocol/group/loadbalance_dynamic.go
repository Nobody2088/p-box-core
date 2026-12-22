package group

// 🔥 P-Box: 负载均衡动态管理 (健康检查 + 成员增删 + 策略切换 + 状态查询 + 连接处理)
// 从 loadbalance.go 拆分，保持单文件 ≤600 行

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// healthCheckLoop 健康检查循环
func (lb *LoadBalance) healthCheckLoop() {
	defer lb.wg.Done()

	for {
		select {
		case <-lb.close:
			return
		case <-lb.ctx.Done():
			return
		case <-lb.healthTicker.C:
			if lb.ctx.Err() != nil {
				return
			}
			lb.performHealthCheck()
		}
	}
}

// [修复] performHealthCheck 改进以避免潜在死锁
func (lb *LoadBalance) performHealthCheck() {
	if lb.ctx.Err() != nil {
		return
	}

	type healthResult struct {
		outbound adapter.Outbound
		healthy  bool
		idx      int
	}

	// 🔥 P-Box 修复: 持锁复制 outbounds，防止并发 AddMember/RemoveMember 导致数据竞争
	lb.access.RLock()
	outbounds := make([]adapter.Outbound, len(lb.outbounds))
	copy(outbounds, lb.outbounds)
	lb.access.RUnlock()

	if len(outbounds) == 0 {
		return
	}
	results := make([]healthResult, len(outbounds))

	// 🔥 P-Box: 并发健康检查，显著缩短 N 个节点的总检查时间
	var wg sync.WaitGroup
	for i, outbound := range outbounds {
		if lb.ctx.Err() != nil {
			return
		}
		results[i].outbound = outbound
		results[i].idx = i

		wg.Add(1)
		go func(idx int, ob adapter.Outbound) {
			defer wg.Done()
			var err error
			if lb.healthURL != "" {
				ctx, cancel := context.WithTimeout(lb.ctx, 5*time.Second)
				_, err = urltest.URLTest(ctx, lb.healthURL, ob)
				cancel()
			} else {
				ctx, cancel := context.WithTimeout(lb.ctx, 3*time.Second)
				conn, dialErr := ob.DialContext(ctx, "tcp", M.ParseSocksaddr("1.1.1.1:443"))
				cancel()
				if conn != nil {
					conn.Close()
				}
				err = dialErr
			}
			results[idx].healthy = (err == nil)
		}(i, outbound)
	}
	wg.Wait()

	// 批量更新健康状态
	for _, result := range results {
		if result.healthy {
			lb.failureCount[result.idx].Store(0)
			lb.addToHealthy(result.outbound)
		} else {
			failures := lb.failureCount[result.idx].Add(1)
			if int(failures) >= lb.maxFailures {
				lb.removeFromHealthy(result.outbound)
			}
		}
	}
}

// [修复] NewConnectionEx 添加连接计数
func (lb *LoadBalance) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = interrupt.ContextWithIsExternalConnection(ctx, true)
	outbound := lb.selectOutboundWithDest(N.NetworkTCP, metadata.Destination)
	if outbound == nil {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("no available outbound"))
		return
	}

	// 增加连接计数
	idx := lb.incrementConnectionCount(outbound)

	// 包装 onClose 回调
	wrappedOnClose := func(it error) {
		lb.decrementConnectionCount(idx)
		if onClose != nil {
			onClose(it)
		}
	}

	if outboundHandler, isHandler := outbound.(adapter.ConnectionHandler); isHandler {
		outboundHandler.NewConnection(ctx, conn, metadata, wrappedOnClose)
	} else {
		lb.connection.NewConnection(ctx, outbound, conn, metadata, wrappedOnClose)
	}
}

// [修复] NewPacketConnectionEx 添加连接计数
func (lb *LoadBalance) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = interrupt.ContextWithIsExternalConnection(ctx, true)
	outbound := lb.selectOutboundWithDest(N.NetworkUDP, metadata.Destination)
	if outbound == nil {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("no available outbound"))
		return
	}

	// 增加连接计数
	idx := lb.incrementConnectionCount(outbound)

	// 包装 onClose 回调
	wrappedOnClose := func(it error) {
		lb.decrementConnectionCount(idx)
		if onClose != nil {
			onClose(it)
		}
	}

	if outboundHandler, isHandler := outbound.(adapter.PacketConnectionHandler); isHandler {
		outboundHandler.NewPacketConnection(ctx, conn, metadata, wrappedOnClose)
	} else {
		lb.connection.NewPacketConnection(ctx, outbound, conn, metadata, wrappedOnClose)
	}
}

// ==================== 🔥 P-Box: DynamicGroup + LoadBalanceGroup 接口实现 ====================

// AddMember 动态添加成员节点（运行时热更新）
func (lb *LoadBalance) AddMember(tag string) error {
	detour, loaded := lb.outboundManager.Outbound(tag)
	if !loaded {
		return E.New("outbound not found: ", tag)
	}

	lb.access.Lock()
	defer lb.access.Unlock()

	// 🔥 P-Box 修复: 在锁内检查重复，防止并发 AddMember 竞态
	for _, t := range lb.tags {
		if t == tag {
			return E.New("member already exists: ", tag)
		}
	}

	idx := len(lb.outbounds)
	lb.tags = append(lb.tags, tag)
	lb.outbounds = append(lb.outbounds, detour)
	lb.outboundIndexMap[detour] = idx
	lb.connectionCount = append(lb.connectionCount, atomic.Int32{})
	lb.failureCount = append(lb.failureCount, atomic.Int32{})
	lb.healthyOutbounds = append(lb.healthyOutbounds, detour)

	// 扩展 bandwidth 数组
	if lb.strategy == StrategyBandwidth {
		lb.bandwidthBytes = append(lb.bandwidthBytes, atomic.Int64{})
		lb.bandwidthAccess.Lock()
		lb.bandwidthWeight = append(lb.bandwidthWeight, 1.0/float64(len(lb.outbounds)))
		lb.bandwidthAccess.Unlock()
	}

	// 🔥 P-Box 修复: 扩展 latencyEMA 数组（latency-aware/adaptive 策略）
	if lb.latencyEMA != nil {
		lb.latencyAccess.Lock()
		lb.latencyEMA = append(lb.latencyEMA, 200) // 默认 200ms
		lb.latencyAccess.Unlock()
	}

	lb.logger.Info("member added: ", tag, " (total: ", len(lb.outbounds), ")")
	return nil
}

// RemoveMember 动态移除成员节点
func (lb *LoadBalance) RemoveMember(tag string) error {
	lb.access.Lock()
	defer lb.access.Unlock()

	targetIdx := -1
	for i, t := range lb.tags {
		if t == tag {
			targetIdx = i
			break
		}
	}
	if targetIdx == -1 {
		return E.New("member not found: ", tag)
	}
	if len(lb.outbounds) <= 1 {
		return E.New("cannot remove last member")
	}

	// 从索引映射中移除
	delete(lb.outboundIndexMap, lb.outbounds[targetIdx])

	// 移除元素
	lb.tags = append(lb.tags[:targetIdx], lb.tags[targetIdx+1:]...)
	lb.outbounds = append(lb.outbounds[:targetIdx], lb.outbounds[targetIdx+1:]...)
	lb.connectionCount = append(lb.connectionCount[:targetIdx], lb.connectionCount[targetIdx+1:]...)
	lb.failureCount = append(lb.failureCount[:targetIdx], lb.failureCount[targetIdx+1:]...)

	// 重建索引映射
	lb.outboundIndexMap = make(map[adapter.Outbound]int, len(lb.outbounds))
	for i, ob := range lb.outbounds {
		lb.outboundIndexMap[ob] = i
	}

	// 从健康列表移除
	newHealthy := make([]adapter.Outbound, 0, len(lb.healthyOutbounds))
	for _, ob := range lb.healthyOutbounds {
		if ob.Tag() != tag {
			newHealthy = append(newHealthy, ob)
		}
	}
	lb.healthyOutbounds = newHealthy

	// 缩减 bandwidth 数组
	if lb.strategy == StrategyBandwidth && targetIdx < len(lb.bandwidthBytes) {
		lb.bandwidthBytes = append(lb.bandwidthBytes[:targetIdx], lb.bandwidthBytes[targetIdx+1:]...)
		lb.bandwidthAccess.Lock()
		if targetIdx < len(lb.bandwidthWeight) {
			lb.bandwidthWeight = append(lb.bandwidthWeight[:targetIdx], lb.bandwidthWeight[targetIdx+1:]...)
		}
		lb.bandwidthAccess.Unlock()
	}

	// 🔥 P-Box 修复: 缩减 latencyEMA 数组（latency-aware/adaptive 策略）
	if lb.latencyEMA != nil {
		lb.latencyAccess.Lock()
		if targetIdx < len(lb.latencyEMA) {
			lb.latencyEMA = append(lb.latencyEMA[:targetIdx], lb.latencyEMA[targetIdx+1:]...)
		}
		lb.latencyAccess.Unlock()
	}

	// 🔥 P-Box 修复: 清理 stickyCache 中引用已删除节点索引的条目
	if lb.stickyCache != nil {
		lb.stickyAccess.Lock()
		for k, cachedIdx := range lb.stickyCache {
			if cachedIdx == targetIdx {
				// 引用的就是被删除的节点，移除缓存
				delete(lb.stickyCache, k)
				delete(lb.stickyCacheTime, k)
			} else if cachedIdx > targetIdx {
				// 索引在被删除节点之后的需要减 1
				lb.stickyCache[k] = cachedIdx - 1
			}
		}
		lb.stickyAccess.Unlock()
	}

	// 🔥 P-Box 修复: 清除 concurrent 缓存（节点列表变了，缓存的 winner 可能失效）
	lb.concurrentWinner = nil

	lb.logger.Info("member removed: ", tag, " (total: ", len(lb.outbounds), ")")
	return nil
}

// SetStrategy 运行时切换负载均衡策略
func (lb *LoadBalance) SetStrategy(strategy string) error {
	switch strategy {
	case StrategyRoundRobin, StrategyRandom, StrategyHash, StrategyConcurrent, StrategyLeastLoad,
		StrategyBandwidth, StrategyP2C, StrategyLatencyAware, StrategyAdaptive, StrategyStickySession:
		// OK
	default:
		return E.New("unsupported strategy: ", strategy)
	}

	lb.access.Lock()
	defer lb.access.Unlock()
	select {
	case <-lb.close:
		return E.New("group closed")
	default:
	}
	oldStrategy := lb.strategy
	if oldStrategy == strategy {
		return nil
	}

	lb.strategy = strategy

	// 如果切换到 bandwidth 策略，需要启动定时器
	if strategy == StrategyBandwidth && oldStrategy != StrategyBandwidth {
		// 🔥 P-Box 修复: 先停止旧的定时器（防止 goroutine 泄露）
		if lb.bandwidthTicker != nil {
			lb.bandwidthTicker.Stop()
		}
		lb.coldStart.Store(true)
		if lb.bandwidthBytes == nil || len(lb.bandwidthBytes) != len(lb.outbounds) {
			lb.bandwidthBytes = make([]atomic.Int64, len(lb.outbounds))
		}
		lb.bandwidthAccess.Lock()
		lb.bandwidthWeight = make([]float64, len(lb.outbounds))
		for i := range lb.bandwidthWeight {
			lb.bandwidthWeight[i] = 1.0 / float64(len(lb.outbounds))
		}
		lb.bandwidthAccess.Unlock()
		if lb.bandwidthTicker != nil {
			lb.bandwidthTicker.Reset(lb.bandwidthWindow)
		} else {
			lb.bandwidthTicker = time.NewTicker(lb.bandwidthWindow)
			lb.wg.Add(1)
			go lb.bandwidthUpdateLoop()
		}
	}

	// 如果从 bandwidth 切换走，停止定时器
	if oldStrategy == StrategyBandwidth && strategy != StrategyBandwidth {
		if lb.bandwidthTicker != nil {
			lb.bandwidthTicker.Stop()

		}
	}

	// 🔥 P-Box 修复: 切换到 latency-aware/adaptive 时启动延迟探测
	if (strategy == StrategyLatencyAware || strategy == StrategyAdaptive) &&
		oldStrategy != StrategyLatencyAware && oldStrategy != StrategyAdaptive {
		lb.latencyAccess.Lock()
		if lb.latencyEMA == nil || len(lb.latencyEMA) != len(lb.outbounds) {
			lb.latencyEMA = make([]float64, len(lb.outbounds))
			for i := range lb.latencyEMA {
				lb.latencyEMA[i] = 200
			}
		}
		lb.latencyAccess.Unlock()
		lb.latencyURL = lb.healthURL
		if lb.latencyURL == "" {
			lb.latencyURL = "https://www.gstatic.com/generate_204"
		}
		if lb.latencyTicker != nil {
			lb.latencyTicker.Reset(15 * time.Second)
		} else {
			lb.latencyTicker = time.NewTicker(15 * time.Second)
			lb.wg.Add(1)
			go lb.latencyProbeLoop()
		}
	}

	// 🔥 P-Box 修复: 从 latency-aware/adaptive 切换走时停止延迟探测
	if (oldStrategy == StrategyLatencyAware || oldStrategy == StrategyAdaptive) &&
		strategy != StrategyLatencyAware && strategy != StrategyAdaptive {
		if lb.latencyTicker != nil {
			lb.latencyTicker.Stop()

		}
	}

	// 🔥 P-Box 修复: 切换到 sticky-session 时初始化缓存（懒初始化也有，这里是预初始化）
	if strategy == StrategyStickySession && oldStrategy != StrategyStickySession {
		lb.stickyAccess.Lock()
		lb.stickyCache = make(map[uint64]int, 1024)
		lb.stickyCacheTime = make(map[uint64]time.Time, 1024)
		lb.stickyCacheTTL = 5 * time.Minute
		lb.stickyAccess.Unlock()
	}

	lb.logger.Info("strategy switched: ", oldStrategy, " -> ", strategy)
	return nil
}

// Status 返回 LoadBalance 详细状态信息
func (lb *LoadBalance) Status() map[string]interface{} {
	lb.access.RLock()
	defer lb.access.RUnlock()

	healthyTags := make([]string, 0, len(lb.healthyOutbounds))
	for _, ob := range lb.healthyOutbounds {
		healthyTags = append(healthyTags, ob.Tag())
	}

	members := make([]map[string]interface{}, 0, len(lb.outbounds))
	for i, ob := range lb.outbounds {
		member := map[string]interface{}{
			"tag":         ob.Tag(),
			"connections": lb.connectionCount[i].Load(),
			"failures":    lb.failureCount[i].Load(),
			"healthy":     lb.failureCount[i].Load() < int32(lb.maxFailures),
		}
		if lb.strategy == StrategyBandwidth && i < len(lb.bandwidthWeight) {
			lb.bandwidthAccess.RLock()
			member["bandwidth_weight"] = lb.bandwidthWeight[i]
			lb.bandwidthAccess.RUnlock()
			if i < len(lb.bandwidthBytes) {
				member["bandwidth_bytes"] = lb.bandwidthBytes[i].Load()
			}
		}
		members = append(members, member)
	}

	return map[string]interface{}{
		"strategy":      lb.strategy,
		"total":         len(lb.outbounds),
		"healthy":       healthyTags,
		"healthy_count": len(healthyTags),
		"members":       members,
		"cold_start":    lb.coldStart.Load(),
	}
}
