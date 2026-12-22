package group

// 🔥 P-Box: 负载均衡策略选择算法 + 后台循环
// 从 loadbalance.go 拆分，保持单文件 ≤600 行

import (
	"context"
	"fmt"
	"hash/fnv"
	"math/rand"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

// selectLeastLoad 选择当前连接数最少的节点
// NOTE: 调用者必须已持有 access.RLock
func (lb *LoadBalance) selectLeastLoad(nodes []adapter.Outbound) adapter.Outbound {
	if len(nodes) == 0 {
		return nil
	}
	if len(lb.connectionCount) == 0 {
		lb.logger.Warn("connectionCount not initialized")
		return nodes[0]
	}

	var minNode adapter.Outbound
	minCount := int32(1<<31 - 1)

	for _, node := range nodes {
		idx := lb.getOutboundIndexLocked(node)
		if idx < 0 {
			lb.logger.Debug("node ", node.Tag(), " not found in outbounds")
			continue
		}
		if idx >= len(lb.connectionCount) {
			lb.logger.Warn("node ", node.Tag(), " index out of range")
			continue
		}

		count := lb.connectionCount[idx].Load()
		if count < minCount {
			minCount = count
			minNode = node
		}
	}

	if minNode == nil {
		return nodes[0]
	}
	return minNode
}

// selectByBandwidth 根据带宽权重加权随机选择节点
// 🔥 P-Box: 带宽越高的节点获得越多新连接
func (lb *LoadBalance) selectByBandwidth(nodes []adapter.Outbound) adapter.Outbound {
	if len(nodes) == 0 {
		return nil
	}
	if len(nodes) == 1 {
		return nodes[0]
	}

	// 🔥 P-Box: 冷启动期间使用 round-robin，确保所有节点均有流量采样
	if lb.coldStart.Load() {
		idx := lb.currentIndex.Add(1) - 1
		return nodes[int(idx)%len(nodes)]
	}

	lb.bandwidthAccess.RLock()
	weights := make([]float64, len(nodes))
	totalWeight := 0.0
	for i, node := range nodes {
		idx := lb.getOutboundIndexLocked(node)
		if idx >= 0 && idx < len(lb.bandwidthWeight) {
			weights[i] = lb.bandwidthWeight[idx]
		} else {
			weights[i] = 1.0 / float64(len(lb.outbounds))
		}
		totalWeight += weights[i]
	}
	lb.bandwidthAccess.RUnlock()

	if totalWeight <= 0 {
		return nodes[rand.Intn(len(nodes))]
	}

	// 加权随机选择
	r := rand.Float64() * totalWeight
	cumulative := 0.0
	for i, w := range weights {
		cumulative += w
		if r <= cumulative {
			return nodes[i]
		}
	}
	return nodes[len(nodes)-1]
}

// jumpConsistentHash Google 的 Jump Consistent Hash 算法
// 论文: "A Fast, Minimal Memory, Consistent Hash Algorithm" (2014)
// 节点增删时只影响 ~1/n 的映射（传统取模会影响几乎全部）
func jumpConsistentHash(key uint64, numBuckets int) int {
	// 🔥 P-Box 修复: 处理 numBuckets <= 1 的边界情况
	if numBuckets <= 1 {
		return 0
	}
	var b, j int64
	b = -1
	j = 0
	for j < int64(numBuckets) {
		b = j
		key = key*2862933555777941757 + 1
		j = int64(float64(b+1) * (float64(int64(1)<<31) / float64((key>>33)+1)))
	}
	if b < 0 {
		return 0
	}
	return int(b)
}

// selectP2C Power of Two Choices 选择算法
// 🔥 P-Box: 随机选 2 个节点，选负载更低的那个
// 数学证明最大负载为 O(log log n)，被 NGINX/HAProxy/Envoy 广泛采用
// NOTE: 调用者必须已持有 access.RLock
func (lb *LoadBalance) selectP2C(nodes []adapter.Outbound) adapter.Outbound {
	if len(nodes) == 0 {
		return nil
	}
	if len(nodes) == 1 {
		return nodes[0]
	}

	// 随机选择两个不同的节点
	idxA := rand.Intn(len(nodes))
	idxB := rand.Intn(len(nodes) - 1)
	if idxB >= idxA {
		idxB++ // 确保选择两个不同的节点
	}

	a := nodes[idxA]
	b := nodes[idxB]

	outboundIdxA := lb.getOutboundIndexLocked(a)
	outboundIdxB := lb.getOutboundIndexLocked(b)

	// 比较连接数，选择负载更低的节点
	var countA, countB int32
	if outboundIdxA >= 0 && outboundIdxA < len(lb.connectionCount) {
		countA = lb.connectionCount[outboundIdxA].Load()
	}
	if outboundIdxB >= 0 && outboundIdxB < len(lb.connectionCount) {
		countB = lb.connectionCount[outboundIdxB].Load()
	}

	if countA <= countB {
		return a
	}
	return b
}

// ==================== 🔥 P-Box: latency-aware 延迟感知策略 ====================

// latencyProbeLoop 后台延迟探测循环
func (lb *LoadBalance) latencyProbeLoop() {
	defer lb.wg.Done()
	// 首次立即探测一次
	lb.probeAllLatencies()
	for {
		select {
		case <-lb.close:
			return
		case <-lb.ctx.Done():
			return
		case <-lb.latencyTicker.C:
			if lb.ctx.Err() != nil {
				return
			}
			lb.probeAllLatencies()
		}
	}
}

// probeAllLatencies 并发探测所有节点延迟
func (lb *LoadBalance) probeAllLatencies() {
	lb.access.RLock()
	outbounds := make([]adapter.Outbound, len(lb.outbounds))
	copy(outbounds, lb.outbounds)
	lb.access.RUnlock()

	if len(outbounds) == 0 {
		return
	}

	type probeResult struct {
		idx     int
		latency float64
	}
	results := make(chan probeResult, len(outbounds))

	for i, ob := range outbounds {
		go func(idx int, outbound adapter.Outbound) {
			defer func() { recover() }()
			start := time.Now()
			ctx, cancel := context.WithTimeout(lb.ctx, 5*time.Second)
			conn, err := outbound.DialContext(ctx, "tcp", M.ParseSocksaddr("1.1.1.1:443"))
			cancel()
			if conn != nil {
				conn.Close()
			}
			latency := float64(3000) // 默认 3000ms（失败）
			if err == nil {
				latency = float64(time.Since(start).Milliseconds())
			}
			results <- probeResult{idx: idx, latency: latency}
		}(i, ob)
	}

	// 收集结果并更新 EMA
	// [P2 修复] 使用 labeled break 确保超时时跳出 for 循环而非仅跳出 select
	const emaAlpha = 0.3
	lb.latencyAccess.Lock()
collectLoop:
	for i := 0; i < len(outbounds); i++ {
		select {
		case r := <-results:
			if r.idx < len(lb.latencyEMA) {
				lb.latencyEMA[r.idx] = emaAlpha*r.latency + (1-emaAlpha)*lb.latencyEMA[r.idx]
			}
		case <-time.After(6 * time.Second):
			break collectLoop
		}
	}
	lb.latencyAccess.Unlock()
}

// selectByLatency 根据延迟加权随机选择节点
// NOTE: 调用者必须已持有 access.RLock
func (lb *LoadBalance) selectByLatency(nodes []adapter.Outbound) adapter.Outbound {
	if len(nodes) == 0 {
		return nil
	}
	if len(nodes) == 1 {
		return nodes[0]
	}

	lb.latencyAccess.RLock()
	weights := make([]float64, len(nodes))
	totalWeight := 0.0
	for i, node := range nodes {
		idx := lb.getOutboundIndexLocked(node)
		latency := float64(200)
		if idx >= 0 && idx < len(lb.latencyEMA) {
			latency = lb.latencyEMA[idx]
		}
		if latency < 1 {
			latency = 1
		}
		// 权重 = 1/延迟，延迟越低权重越高
		weights[i] = 1000.0 / latency
		totalWeight += weights[i]
	}
	lb.latencyAccess.RUnlock()

	if totalWeight <= 0 {
		return nodes[rand.Intn(len(nodes))]
	}

	// 加权随机
	r := rand.Float64() * totalWeight
	cumulative := 0.0
	for i, w := range weights {
		cumulative += w
		if r <= cumulative {
			return nodes[i]
		}
	}
	return nodes[len(nodes)-1]
}

// ==================== 🔥 P-Box: adaptive 自适应综合策略 ====================

// selectAdaptive 综合四维指标选择节点
// 指标权重: 延迟 40% + 连接数 25% + 带宽 25% + 失败率 10%
// NOTE: 调用者必须已持有 access.RLock
func (lb *LoadBalance) selectAdaptive(nodes []adapter.Outbound) adapter.Outbound {
	if len(nodes) == 0 {
		return nil
	}
	if len(nodes) == 1 {
		return nodes[0]
	}

	scores := make([]float64, len(nodes))
	totalScore := 0.0

	lb.latencyAccess.RLock()
	for i, node := range nodes {
		idx := lb.getOutboundIndexLocked(node)
		if idx < 0 {
			scores[i] = 1.0
			totalScore += 1.0
			continue
		}

		// 1. 延迟分 (40%) — 越低越好
		latency := float64(200)
		if idx < len(lb.latencyEMA) {
			latency = lb.latencyEMA[idx]
		}
		if latency < 1 {
			latency = 1
		}
		latencyScore := 1000.0 / latency

		// 2. 连接数分 (25%) — 越少越好
		connCount := float64(1)
		if idx < len(lb.connectionCount) {
			connCount = float64(lb.connectionCount[idx].Load()) + 1
		}
		connScore := 1.0 / connCount

		// 3. 带宽分 (25%) — 越高越好
		bwScore := 1.0
		lb.bandwidthAccess.RLock()
		if idx < len(lb.bandwidthWeight) {
			bwScore = lb.bandwidthWeight[idx] + 0.01 // 避免 0
		}
		lb.bandwidthAccess.RUnlock()

		// 4. 失败率分 (10%) — 失败越少越好
		failScore := 1.0
		if idx < len(lb.failureCount) {
			failures := lb.failureCount[idx].Load()
			if failures > 0 {
				failScore = 1.0 / (float64(failures) + 1)
			}
		}

		// 综合得分
		score := 0.40*latencyScore + 0.25*connScore*10 + 0.25*bwScore*10 + 0.10*failScore*10
		scores[i] = score
		totalScore += score
	}
	lb.latencyAccess.RUnlock()

	if totalScore <= 0 {
		return nodes[rand.Intn(len(nodes))]
	}

	// 加权随机
	r := rand.Float64() * totalScore
	cumulative := 0.0
	for i, s := range scores {
		cumulative += s
		if r <= cumulative {
			return nodes[i]
		}
	}
	return nodes[len(nodes)-1]
}

// ==================== 🔥 P-Box: sticky-session 粘性会话策略 ====================

// selectSticky 粘性会话选择 — 同一目标固定走同一节点
// NOTE: 调用者必须已持有 access.RLock
func (lb *LoadBalance) selectSticky(nodes []adapter.Outbound, destination M.Socksaddr) adapter.Outbound {
	if len(nodes) == 0 {
		return nil
	}
	if len(nodes) == 1 {
		return nodes[0]
	}

	// 计算目标哈希
	h := fnv.New64a()
	h.Write([]byte(destination.AddrString()))
	destHash := h.Sum64()

	// 查找缓存
	lb.stickyAccess.RLock()
	if lb.stickyCache != nil {
		if cachedIdx, ok := lb.stickyCache[destHash]; ok {
			if cachedTime, timeOK := lb.stickyCacheTime[destHash]; timeOK {
				if time.Since(cachedTime) < lb.stickyCacheTTL && cachedIdx < len(lb.outbounds) {
					cachedNode := lb.outbounds[cachedIdx]
					// 检查节点是否仍然健康
					for _, n := range nodes {
						if n == cachedNode {
							lb.stickyAccess.RUnlock()
							return cachedNode
						}
					}
				}
			}
		}
	} // end if stickyCache != nil
	lb.stickyAccess.RUnlock()

	// 缓存未命中或节点不健康，用 P2C 选择新节点
	selected := lb.selectP2C(nodes)
	if selected != nil {
		idx := lb.getOutboundIndexLocked(selected)
		lb.stickyAccess.Lock()
		// 🔥 P-Box 修复: 懒初始化 map，防止 SetStrategy 动态切换到 sticky-session 时 nil map panic
		if lb.stickyCache == nil {
			lb.stickyCache = make(map[uint64]int, 1024)
		}
		if lb.stickyCacheTime == nil {
			lb.stickyCacheTime = make(map[uint64]time.Time, 1024)
		}
		if lb.stickyCacheTTL <= 0 {
			lb.stickyCacheTTL = 5 * time.Minute
		}
		lb.stickyCache[destHash] = idx
		lb.stickyCacheTime[destHash] = time.Now()
		// 简单的缓存清理：超过 10000 条时清理最旧的一半
		if len(lb.stickyCache) > 10000 {
			count := 0
			for k, t := range lb.stickyCacheTime {
				if time.Since(t) > lb.stickyCacheTTL || count > 5000 {
					delete(lb.stickyCache, k)
					delete(lb.stickyCacheTime, k)
				}
				count++
			}
		}
		lb.stickyAccess.Unlock()
	}
	return selected
}

// bandwidthUpdateLoop 定期更新带宽权重
func (lb *LoadBalance) bandwidthUpdateLoop() {
	defer lb.wg.Done()
	for {
		select {
		case <-lb.close:
			return
		case <-lb.ctx.Done():
			return
		case <-lb.bandwidthTicker.C:
			if lb.ctx.Err() != nil {
				return
			}
			lb.updateBandwidthWeights()
		}
	}
}

// updateBandwidthWeights 根据实际流量计算各节点带宽权重
func (lb *LoadBalance) updateBandwidthWeights() {
	// 🔥 P-Box 修复: 持锁读取 outbounds 长度，防止并发 AddMember/RemoveMember 导致越界
	lb.access.RLock()
	nodeCount := len(lb.outbounds)
	bwLen := len(lb.bandwidthBytes)
	defer lb.access.RUnlock()

	if nodeCount == 0 {
		return
	}

	// 🔥 P-Box 修复: 使用 min(nodeCount, bwLen) 防止 bandwidthBytes 数组越界
	if bwLen < nodeCount {
		nodeCount = bwLen
	}
	if nodeCount == 0 {
		return
	}

	// 读取并重置字节计数
	totalBytes := int64(0)
	bytes := make([]int64, nodeCount)
	for i := 0; i < nodeCount; i++ {
		bytes[i] = lb.bandwidthBytes[i].Swap(0)
		totalBytes += bytes[i]
	}

	// 最小权重 = 均等份额的 10%，确保低流量节点也能分到连接
	minWeight := 1.0 / float64(nodeCount*10)
	newWeights := make([]float64, nodeCount)

	if totalBytes > 0 {
		for i := 0; i < nodeCount; i++ {
			w := float64(bytes[i]) / float64(totalBytes)
			if w < minWeight {
				w = minWeight
			}
			newWeights[i] = w
		}
	} else {
		// 无流量数据，等权
		equalWeight := 1.0 / float64(nodeCount)
		for i := range newWeights {
			newWeights[i] = equalWeight
		}
	}

	// 日志输出各节点带宽
	windowSec := lb.bandwidthWindow.Seconds()
	if windowSec <= 0 {
		windowSec = 30
	}
	outboundsCopy := lb.outbounds
	for i := 0; i < nodeCount && i < len(outboundsCopy); i++ {
		mbps := float64(bytes[i]) * 8 / windowSec / 1_000_000
		lb.logger.Debug("bandwidth: ", outboundsCopy[i].Tag(),
			" = ", fmt.Sprintf("%.2f", mbps), " Mbps",
			" (weight: ", fmt.Sprintf("%.3f", newWeights[i]), ")")
	}

	// 🔥 P-Box 优化: 使用 EMA (指数移动平均) 平滑权重，避免窗口切换时权重突变
	const emaAlpha = 0.3 // 新数据权重 30%，历史权重 70%
	lb.bandwidthAccess.Lock()
	if len(lb.bandwidthWeight) == len(newWeights) && totalBytes > 0 {
		// 有历史数据时使用 EMA 平滑
		for i := range newWeights {
			lb.bandwidthWeight[i] = emaAlpha*newWeights[i] + (1-emaAlpha)*lb.bandwidthWeight[i]
		}
	} else {
		// 首次更新或长度不匹配时直接赋值
		lb.bandwidthWeight = newWeights
	}
	lb.bandwidthAccess.Unlock()

	// 🔥 P-Box: 首次更新完成，结束冷启动
	if lb.coldStart.CompareAndSwap(true, false) {
		lb.logger.Info("bandwidth strategy: cold start completed, switching to weighted selection")
	}
}

// selectConcurrentNodes 选择多个节点用于并发竞速
func (lb *LoadBalance) selectConcurrentNodes(network string) []adapter.Outbound {
	lb.access.RLock()
	defer lb.access.RUnlock()

	healthyNodes := lb.getHealthyNodesForNetwork(network)
	if len(healthyNodes) == 0 {
		return lb.outbounds
	}

	count := lb.concurrentCount
	if count <= 0 || count > len(healthyNodes) {
		count = len(healthyNodes)
	}

	return healthyNodes[:count]
}

// getHealthyNodesForNetwork 获取支持指定网络类型的健康节点
func (lb *LoadBalance) getHealthyNodesForNetwork(network string) []adapter.Outbound {
	var nodes []adapter.Outbound
	for _, node := range lb.healthyOutbounds {
		for _, n := range node.Network() {
			if n == network {
				nodes = append(nodes, node)
				break
			}
		}
	}
	return nodes
}
