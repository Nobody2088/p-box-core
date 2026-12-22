package group

import (
	"context"
	"hash/fnv"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func RegisterLoadBalance(registry *outbound.Registry) {
	outbound.Register[option.LoadBalanceOutboundOptions](registry, C.TypeLoadBalance, NewLoadBalance)
}

var (
	_ adapter.GroupView               = (*LoadBalance)(nil)
	_ adapter.ConnectionHandler       = (*LoadBalance)(nil)
	_ adapter.PacketConnectionHandler = (*LoadBalance)(nil)
	_ adapter.DynamicGroup            = (*LoadBalance)(nil)
	_ adapter.LoadBalanceGroup        = (*LoadBalance)(nil)
)

// 负载均衡策略常量
const (
	StrategyRoundRobin    = "round-robin"    // 轮询：每个连接依次分配到不同节点
	StrategyRandom        = "random"         // 随机：随机选择节点
	StrategyHash          = "hash"           // 哈希：基于目标地址哈希分配
	StrategyConcurrent    = "concurrent"     // 并发竞速：多节点同时尝试，最快成功的继续
	StrategyLeastLoad     = "least-load"     // 最小负载：选择当前连接数最少的节点
	StrategyBandwidth     = "bandwidth"      // 🔥 带宽感知：被动统计流量，按实际带宽权重分配连接
	StrategyP2C           = "p2c"            // 🔥 P-Box: Power of Two Choices，随机选2个节点取负载更低的
	StrategyLatencyAware  = "latency-aware"  // 🔥 P-Box: 延迟感知，优先选择低延迟节点
	StrategyAdaptive      = "adaptive"       // 🔥 P-Box: 自适应综合，延迟+连接数+带宽+失败率四维评分
	StrategyStickySession = "sticky-session" // 🔥 P-Box: 粘性会话，同一目标域名固定走同一节点
)

type LoadBalance struct {
	outbound.Adapter
	ctx                          context.Context
	cancel                       context.CancelFunc
	outboundManager              adapter.OutboundManager
	connection                   adapter.ConnectionManager
	logger                       log.ContextLogger
	tags                         []string
	strategy                     string
	concurrentCount              int // 并发竞速时同时尝试的节点数
	healthCheck                  bool
	healthURL                    string
	healthInterval               time.Duration
	maxFailures                  int
	recoveryInterval             time.Duration
	outbounds                    []adapter.Outbound
	healthyOutbounds             []adapter.Outbound
	failureCount                 []atomic.Int32
	connectionCount              []atomic.Int32 // 每个节点的当前连接数
	currentIndex                 atomic.Uint32
	interruptGroup               *interrupt.Group
	interruptExternalConnections bool
	access                       sync.RWMutex
	healthTicker                 *time.Ticker
	close                        chan struct{}
	closeOnce                    sync.Once
	started                      bool
	wg                           sync.WaitGroup
	// 🔥 P-Box: 带宽感知策略字段
	bandwidthBytes  []atomic.Int64 // 每个节点在当前窗口内的累计传输字节数
	bandwidthWeight []float64      // 每个节点的带宽权重 (0~1)
	bandwidthAccess sync.RWMutex   // 保护 bandwidthWeight 的读写锁
	bandwidthWindow time.Duration  // 带宽统计窗口（默认 30s）
	bandwidthTicker *time.Ticker   // 带宽权重更新定时器
	// 🔥 P-Box: 性能优化 - O(1) 节点索引查找
	outboundIndexMap map[adapter.Outbound]int
	// 🔥 P-Box: bandwidth 冷启动标记（首次权重更新前为 true）
	coldStart atomic.Bool
	// 🔥 P-Box: concurrent 策略竞速结果缓存（避免每次连接都竞速浪费资源）
	concurrentWinner     adapter.Outbound // 上次竞速胜出的节点
	concurrentWinnerTime time.Time        // 胜出时间
	concurrentCacheTTL   time.Duration    // 缓存有效期（默认 30s）
	// 🔥 P-Box: latency-aware / adaptive 策略字段
	latencyEMA    []float64    // 各节点 EMA 平滑延迟 (毫秒)
	latencyAccess sync.RWMutex // 保护 latencyEMA
	latencyTicker *time.Ticker // 延迟探测定时器
	latencyURL    string       // 延迟探测 URL（默认使用 healthURL）
	// 🔥 P-Box: sticky-session 策略字段
	stickyCache     map[uint64]int       // hash(destination) -> outbound index
	stickyCacheTime map[uint64]time.Time // hash -> 缓存时间
	stickyAccess    sync.RWMutex
	stickyCacheTTL  time.Duration // 缓存 TTL (默认 5 分钟)
}

func NewLoadBalance(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.LoadBalanceOutboundOptions) (adapter.Outbound, error) {
	if len(options.Outbounds) == 0 {
		return nil, E.New("missing outbounds")
	}

	strategy := options.Strategy
	if strategy == "" {
		strategy = StrategyRoundRobin
	}

	// 验证策略是否支持
	switch strategy {
	case StrategyRoundRobin, StrategyRandom, StrategyHash, StrategyConcurrent, StrategyLeastLoad,
		StrategyBandwidth, StrategyP2C, StrategyLatencyAware, StrategyAdaptive, StrategyStickySession:
		// 支持的策略
	default:
		return nil, E.New("unsupported strategy: ", strategy)
	}

	maxFailures := options.MaxFailures
	if maxFailures == 0 {
		maxFailures = 3
	}

	healthInterval := time.Duration(options.HealthInterval)
	if healthInterval == 0 {
		healthInterval = 1 * time.Minute
	}

	recoveryInterval := time.Duration(options.RecoveryInterval)
	if recoveryInterval == 0 {
		recoveryInterval = 5 * time.Minute
	}

	ctx, cancel := context.WithCancel(ctx)

	concurrentCount := options.ConcurrentCount
	if concurrentCount <= 0 {
		concurrentCount = 3 // 默认并发 3 个节点
	}

	// 🔥 P-Box: 带宽统计窗口
	bandwidthWindow := time.Duration(options.BandwidthWindow)
	if bandwidthWindow <= 0 {
		bandwidthWindow = 30 * time.Second
	}

	// 初始化等权重
	nodeCount := len(options.Outbounds)
	equalWeight := 1.0 / float64(nodeCount)
	initialWeights := make([]float64, nodeCount)
	for i := range initialWeights {
		initialWeights[i] = equalWeight
	}

	return &LoadBalance{
		Adapter:                      outbound.NewAdapter(C.TypeLoadBalance, tag, nil, options.Outbounds),
		ctx:                          ctx,
		cancel:                       cancel,
		outboundManager:              service.FromContext[adapter.OutboundManager](ctx),
		connection:                   service.FromContext[adapter.ConnectionManager](ctx),
		logger:                       logger,
		tags:                         options.Outbounds,
		strategy:                     strategy,
		concurrentCount:              concurrentCount,
		healthCheck:                  options.HealthCheck,
		healthURL:                    options.HealthURL,
		healthInterval:               healthInterval,
		maxFailures:                  maxFailures,
		recoveryInterval:             recoveryInterval,
		failureCount:                 make([]atomic.Int32, nodeCount),
		connectionCount:              make([]atomic.Int32, nodeCount),
		interruptGroup:               interrupt.NewGroup(),
		interruptExternalConnections: options.InterruptExistConnections,
		close:                        make(chan struct{}),
		bandwidthBytes:               make([]atomic.Int64, nodeCount),
		bandwidthWeight:              initialWeights,
		bandwidthWindow:              bandwidthWindow,
	}, nil
}

func (lb *LoadBalance) Network() []string {
	lb.access.RLock()
	defer lb.access.RUnlock()
	if len(lb.healthyOutbounds) > 0 {
		return lb.healthyOutbounds[0].Network()
	}
	return []string{N.NetworkTCP, N.NetworkUDP}
}

func (lb *LoadBalance) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	scope.Add(lb.Close)
	lb.outbounds = make([]adapter.Outbound, 0, len(lb.tags))
	for i, tag := range lb.tags {
		detour, loaded := lb.outboundManager.Outbound(tag)
		if !loaded {
			return E.New("outbound ", i, " not found: ", tag)
		}
		lb.outbounds = append(lb.outbounds, detour)
	}

	// 🔥 P-Box: 构建 O(1) 索引映射
	lb.outboundIndexMap = make(map[adapter.Outbound]int, len(lb.outbounds))
	for i, ob := range lb.outbounds {
		lb.outboundIndexMap[ob] = i
	}

	// 初始化所有节点为健康状态
	lb.access.Lock()
	lb.healthyOutbounds = make([]adapter.Outbound, len(lb.outbounds))
	copy(lb.healthyOutbounds, lb.outbounds)
	lb.access.Unlock()

	lb.started = true

	// 启动健康检查
	if lb.healthCheck {
		lb.healthTicker = time.NewTicker(lb.healthInterval)
		lb.wg.Add(1)
		go lb.healthCheckLoop()
	}

	// 🔥 P-Box: bandwidth 策略启动带宽权重更新定时器
	if lb.strategy == StrategyBandwidth {
		lb.coldStart.Store(true) // 冷启动标记
		lb.bandwidthTicker = time.NewTicker(lb.bandwidthWindow)
		lb.wg.Add(1)
		go lb.bandwidthUpdateLoop()
	}

	// 🔥 P-Box: latency-aware / adaptive 策略启动延迟探测
	if lb.strategy == StrategyLatencyAware || lb.strategy == StrategyAdaptive {
		lb.latencyEMA = make([]float64, len(lb.outbounds))
		for i := range lb.latencyEMA {
			lb.latencyEMA[i] = 200 // 默认 200ms
		}
		lb.latencyURL = lb.healthURL
		if lb.latencyURL == "" {
			lb.latencyURL = "https://www.gstatic.com/generate_204"
		}
		lb.latencyTicker = time.NewTicker(15 * time.Second)
		lb.wg.Add(1)
		go lb.latencyProbeLoop()
	}

	// 🔥 P-Box: sticky-session 策略初始化缓存
	if lb.strategy == StrategyStickySession {
		lb.stickyCache = make(map[uint64]int, 1024)
		lb.stickyCacheTime = make(map[uint64]time.Time, 1024)
		lb.stickyCacheTTL = 5 * time.Minute
	}

	lb.logger.Info("loadbalance started with ", len(lb.outbounds), " outbounds, strategy: ", lb.strategy)
	return nil
}

func (lb *LoadBalance) Close() error {
	lb.closeOnce.Do(func() {
		if lb.cancel != nil {
			lb.cancel()
		}
		close(lb.close)
		lb.access.Lock()
		if lb.healthTicker != nil {
			lb.healthTicker.Stop()
		}
		if lb.bandwidthTicker != nil {
			lb.bandwidthTicker.Stop()
		}
		if lb.latencyTicker != nil {
			lb.latencyTicker.Stop()
		}
		lb.access.Unlock()

		done := make(chan struct{})
		go func() {
			lb.wg.Wait()
			close(done)
		}()

		select {
		case <-done:
			lb.logger.Debug("loadbalance goroutine exited cleanly")
		case <-time.After(3 * time.Second):
			lb.logger.Warn("loadbalance goroutine exit timeout")
		}
	})
	return nil
}

func (lb *LoadBalance) Now() string {
	lb.access.RLock()
	defer lb.access.RUnlock()
	if len(lb.healthyOutbounds) > 0 {
		idx := int(lb.currentIndex.Load() % uint32(len(lb.healthyOutbounds)))
		return lb.healthyOutbounds[idx].Tag()
	}
	if len(lb.tags) > 0 {
		return lb.tags[0]
	}
	return ""
}

func (lb *LoadBalance) All() []string {
	lb.access.RLock()
	defer lb.access.RUnlock()
	return append([]string(nil), lb.tags...)
}

// selectOutboundWithDest 根据策略选择一个健康的出站节点（带目标地址）
// [修复] 添加 destination 参数用于 hash 策略
func (lb *LoadBalance) selectOutboundWithDest(network string, destination M.Socksaddr) adapter.Outbound {
	lb.access.RLock()
	defer lb.access.RUnlock()

	healthyNodes := lb.getHealthyNodesForNetwork(network)
	if len(healthyNodes) == 0 {
		if len(lb.outbounds) > 0 {
			return lb.outbounds[0]
		}
		return nil
	}

	switch lb.strategy {
	case StrategyRandom:
		return healthyNodes[rand.Intn(len(healthyNodes))]
	case StrategyHash:
		// 🔥 P-Box 修复: 使用 Jump Consistent Hash 替代简单取模
		// 优势: 节点增删时只影响 ~1/n 的连接（而非全部重映射）
		key := destination.String()
		h := fnv.New64a()
		h.Write([]byte(key))
		bucket := jumpConsistentHash(h.Sum64(), len(healthyNodes))
		return healthyNodes[bucket]
	case StrategyLeastLoad:
		return lb.selectLeastLoad(healthyNodes)
	case StrategyConcurrent:
		// 并发模式在 DialContext 中单独处理
		return lb.selectLeastLoad(healthyNodes)
	case StrategyBandwidth:
		return lb.selectByBandwidth(healthyNodes)
	case StrategyP2C:
		return lb.selectP2C(healthyNodes)
	case StrategyLatencyAware:
		return lb.selectByLatency(healthyNodes)
	case StrategyAdaptive:
		return lb.selectAdaptive(healthyNodes)
	case StrategyStickySession:
		return lb.selectSticky(healthyNodes, destination)
	default: // round-robin
		idx := lb.currentIndex.Add(1) - 1
		return healthyNodes[int(idx%uint32(len(healthyNodes)))]
	}
}

// selectOutbound 根据策略选择一个健康的出站节点（不带目标地址，向后兼容）
func (lb *LoadBalance) selectOutbound(network string) adapter.Outbound {
	return lb.selectOutboundWithDest(network, M.Socksaddr{})
}

// incrementConnectionCount 增加连接计数
func (lb *LoadBalance) incrementConnectionCount(outbound adapter.Outbound) int {
	lb.access.RLock()
	defer lb.access.RUnlock()
	idx := lb.getOutboundIndexLocked(outbound)
	if idx >= 0 && idx < len(lb.connectionCount) {
		lb.connectionCount[idx].Add(1)
	}
	return idx
}

// decrementConnectionCount 减少连接计数
func (lb *LoadBalance) decrementConnectionCount(idx int) {
	lb.access.RLock()
	defer lb.access.RUnlock()
	if idx >= 0 && idx < len(lb.connectionCount) {
		lb.connectionCount[idx].Add(-1)
	}
}

// wrapConnWithCount 包装连接以在关闭时减少计数
func (lb *LoadBalance) wrapConnWithCount(conn net.Conn, idx int, ctx context.Context) net.Conn {
	// 🔥 P-Box 魔改: 检查是否是受保护的连接（如 DNS）
	var wrappedConn net.Conn
	if interrupt.IsProtectedConnectionFromContext(ctx) {
		wrappedConn = lb.interruptGroup.NewProtectedConn(conn, interrupt.IsExternalConnectionFromContext(ctx))
	} else {
		wrappedConn = lb.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx))
	}

	// 🔥 P-Box: bandwidth 策略时传递字节计数器
	bwBytes := lb.bandwidthCounter(idx)

	return &countedConn{
		Conn: wrappedConn,
		onClose: func() {
			lb.decrementConnectionCount(idx)
		},
		bandwidthBytes: bwBytes,
	}
}

// markUnhealthy 标记节点为不健康
func (lb *LoadBalance) markUnhealthy(outbound adapter.Outbound, err error) {
	// 🔥 P-Box 修复: 自身/客户端取消、我方主动关闭的连接都不是节点故障，不计失败。
	//   concurrent 策略下首个拨通者会 cancel 掉其余拨号，那些 goroutine 返回
	//   context canceled 后被原样计入失败；竞速结果缓存 30s 一轮、maxFailures 默认 3，
	//   约 90 秒后除最快节点外全部被移出健康列表，而每次移除都会 Interrupt 整组连接，
	//   策略实际退化成单节点。判定口径与 failover 的 shouldCountFailure 保持一致。
	if !shouldCountFailure(err) {
		return
	}
	lb.access.RLock()
	idx := lb.getOutboundIndexLocked(outbound)
	if idx < 0 || idx >= len(lb.failureCount) {
		lb.access.RUnlock()
		return
	}

	failures := lb.failureCount[idx].Add(1)
	lb.access.RUnlock()
	lb.logger.Warn("outbound ", outbound.Tag(), " failed (", failures, "/", lb.maxFailures, "): ", err)

	if int(failures) >= lb.maxFailures {
		lb.removeFromHealthy(outbound)
	}
}

// markHealthy 标记节点为健康
func (lb *LoadBalance) markHealthy(outbound adapter.Outbound) {

	lb.addToHealthy(outbound)
}

// removeFromHealthy 从健康列表移除节点
func (lb *LoadBalance) removeFromHealthy(outbound adapter.Outbound) {
	lb.access.Lock()

	for i, o := range lb.healthyOutbounds {
		if o == outbound {
			lb.healthyOutbounds = append(lb.healthyOutbounds[:i], lb.healthyOutbounds[i+1:]...)
			lb.logger.Warn("🔴 outbound ", outbound.Tag(), " removed from healthy list, remaining: ", len(lb.healthyOutbounds))
			lb.access.Unlock()
			lb.interruptGroup.Interrupt(lb.interruptExternalConnections)
			return
		}
	}
	lb.access.Unlock()
}

// addToHealthy 添加节点到健康列表
func (lb *LoadBalance) addToHealthy(outbound adapter.Outbound) {
	lb.access.Lock()
	defer lb.access.Unlock()
	idx := lb.getOutboundIndexLocked(outbound)
	if idx < 0 || idx >= len(lb.failureCount) {
		return
	}
	lb.failureCount[idx].Store(0)

	for _, o := range lb.healthyOutbounds {
		if o == outbound {
			return
		}
	}

	lb.healthyOutbounds = append(lb.healthyOutbounds, outbound)
	lb.logger.Info("🟢 outbound ", outbound.Tag(), " added to healthy list, total: ", len(lb.healthyOutbounds))
}

// getOutboundIndex 获取节点在列表中的索引（带锁保护）
// 🔥 P-Box 修复: 加读锁保护 map 并发访问，防止 concurrent map read and map write panic
func (lb *LoadBalance) getOutboundIndex(outbound adapter.Outbound) int {
	lb.access.RLock()
	idx, ok := lb.outboundIndexMap[outbound]
	lb.access.RUnlock()
	if ok {
		return idx
	}
	return -1
}

// getOutboundIndexLocked 获取节点在列表中的索引（调用者已持有锁）
func (lb *LoadBalance) getOutboundIndexLocked(outbound adapter.Outbound) int {
	if idx, ok := lb.outboundIndexMap[outbound]; ok {
		return idx
	}
	return -1
}

func (lb *LoadBalance) bandwidthCounter(idx int) *atomic.Int64 {
	lb.access.RLock()
	defer lb.access.RUnlock()
	if lb.strategy == StrategyBandwidth && idx >= 0 && idx < len(lb.bandwidthBytes) {
		return &lb.bandwidthBytes[idx]
	}
	return nil
}
