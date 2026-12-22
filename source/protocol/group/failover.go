package group

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"

	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func RegisterFailover(registry *outbound.Registry) {
	outbound.Register[option.FailoverOutboundOptions](registry, C.TypeFailover, NewFailover)
}

// 🔥 P-Box(根治抖动/核心修复): 判断一个错误是否代表【节点真的有问题】，从而是否应计入失败计数并可能触发切换。
//
//	关键洞察(来自线上核心日志)：failover 反复误切的真正元凶是把【自身/客户端造成的连接终止】误计为节点故障——
//	  - "operation was canceled" / context.Canceled：客户端提前放弃 或 我们自己的 connect_timeout/interrupt 取消了拨号
//	  - "use of closed network connection" / net.ErrClosed：interrupt_exist_connections=true 时我们主动关闭了旧连接
//	这些都不是"节点不可用"。旧逻辑无条件计数 → 每次切换的 Interrupt() 都会产生一批被关闭/取消的连接 →
//	被误计为失败 → 把另一个节点也顶到 5/5 → all outbounds failed → 再 Interrupt → 自激振荡(乒乓抖动)。
//	因此：只有"节点侧"错误(连接被拒/超时/网络不可达/握手失败/EOF 等)才计入；自身取消/关闭一律不计。
func shouldCountFailure(err error) bool {
	if err == nil {
		return false
	}
	// 自身/客户端取消 或 我们主动关闭的连接 → 不是节点故障。
	if errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
		return false
	}
	s := err.Error()
	if strings.Contains(s, "operation was canceled") ||
		strings.Contains(s, "context canceled") ||
		strings.Contains(s, "use of closed network connection") {
		return false
	}
	// 其余(connection refused / i/o timeout / deadline exceeded / no route to host / handshake failed / EOF 等)
	// 视为节点侧真实故障，计入。
	return true
}

var (
	_ adapter.GroupView               = (*Failover)(nil)
	_ adapter.ConnectionHandler       = (*Failover)(nil)
	_ adapter.PacketConnectionHandler = (*Failover)(nil)
	_ adapter.DynamicGroup            = (*Failover)(nil)
)

type Failover struct {
	outbound.Adapter
	ctx                 context.Context
	cancel              context.CancelFunc // 🔥 新增：用于取消 context
	outboundManager     adapter.OutboundManager
	connection          adapter.ConnectionManager
	logger              log.ContextLogger
	tags                []string
	maxFailures         int
	recoveryInterval    time.Duration
	recoveryURL         string
	connectTimeout      time.Duration // 🔥 P-Box(P0): 单次拨号超时；0=不额外限时（保持调用方 ctx 原行为）
	healthURL           string        // 🔥 P-Box(P1): 在用节点主动健康检查 URL；空=不启用（维持纯被动切换）
	healthInterval      time.Duration // 🔥 P-Box(P1): 主动健康检查周期；<=0=不启用
	outbounds           []adapter.Outbound
	selected            atomic.Int32
	consecutiveFailures []atomic.Int32
	// 🔥 P-Box 修复: 主动健康检查(#20)专用的失败计数，与被动路径的 consecutiveFailures 分开。
	//   共用一个计数器时，只要节点上还有流量（拨号成功 / 连接存活≥5s 都会 Store(0)），
	//   主动探测每周期 +1 的计数就会被立刻清零，永远达不到 max_failures ——
	//   而"连上了、握手过了、之后数据静默黑洞"恰恰是 #20 唯一想治的场景，等于功能失效。
	healthFailures []atomic.Int32
	// 🔥 P-Box(防误切/抖动): 每个节点最近一次"确有活性"(成功拨号 / 干净关闭 / 连接存活≥5s)的时间(UnixNano)，0=从未。
	//   用于让健康节点上正常的早关连接(目的地 RST / 客户端取消 / QUIC 竞速败者等)不被误计为"节点故障"。
	lastActiveNano []atomic.Int64
	// 🔥 P-Box(防抖动): 每个节点被切走后的"回切惩罚"截止时间(UnixNano)。recovery 在此窗口内不把它切回来，
	//   避免"切走→10s 后 recovery 探测健康→切回→又失败→再切走"的乒乓抖动。
	penaltyUntilNano             []atomic.Int64
	passiveGrace                 time.Duration // 被动失败判定宽限：此窗口内有过活性 → 早关连接不计入节点故障
	recoveryPenalty              time.Duration // 被切走后多久内不回切该节点
	recoveryConfirmGap           time.Duration // 回切前两次探测之间的间隔；两次都通过才回切
	confirming                   atomic.Bool   // 🔥 P-Box(根治抖动): 是否已有"被动失败→主动探测确认"在进行，避免并发重复探测
	interruptGroup               *interrupt.Group
	interruptExternalConnections bool
	access                       sync.Mutex
	recoveryTicker               *time.Ticker
	healthTicker                 *time.Ticker // 🔥 P-Box(P1): 在用节点主动健康检查 ticker（healthInterval>0 才建）
	close                        chan struct{}
	closeOnce                    sync.Once // 🔥 新增：确保只关闭一次
	started                      bool
	// closing 由 f.access 保护，Close() 在持锁时置位。
	// 用途：verifyLocked 必然在持有 f.access 时被调用，
	// 于是「检查 closing」与「wg.Add(1)」处在同一临界区，可彻底杜绝
	// 「计数归零后、Wait 未返回期间再 Add」导致的 WaitGroup panic。
	// 仅用 ctx.Err() 判断是 check-then-act，关不掉这个窗口。
	epoch     uint64
	outage    bool
	verifyGap time.Duration
	closing   bool
	wg        sync.WaitGroup // 🔥 新增：等待 goroutine 退出
	// 🔥 P-Box: HTTP Webhook 通知（Linux 平台替代 iOS 回调）
	nodeSwitchWebhook     string
	allNodesFailedWebhook string
	webhookToken          string
}

func NewFailover(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.FailoverOutboundOptions) (adapter.Outbound, error) {
	if len(options.Outbounds) == 0 {
		return nil, E.New("missing outbounds")
	}

	maxFailures := options.MaxFailures
	if maxFailures <= 0 {
		maxFailures = 3
	}

	recoveryInterval := time.Duration(options.RecoveryInterval)
	if recoveryInterval <= 0 {
		recoveryInterval = 5 * time.Minute
	}

	// 🔥 P-Box(防抖动): 被切走的节点在此窗口内不被 recovery 切回；取 recoveryInterval 的 3 倍，且不低于 3 分钟。
	recoveryPenalty := recoveryInterval * 3
	if recoveryPenalty < 3*time.Minute {
		recoveryPenalty = 3 * time.Minute
	}

	// 🔥 创建带取消的 context
	ctx, cancel := context.WithCancel(ctx)

	return &Failover{
		Adapter:                      outbound.NewAdapter(C.TypeFailover, tag, nil, options.Outbounds),
		ctx:                          ctx,
		cancel:                       cancel,
		outboundManager:              service.FromContext[adapter.OutboundManager](ctx),
		connection:                   service.FromContext[adapter.ConnectionManager](ctx),
		logger:                       logger,
		tags:                         options.Outbounds,
		maxFailures:                  maxFailures,
		recoveryInterval:             recoveryInterval,
		recoveryURL:                  options.RecoveryURL,
		connectTimeout:               time.Duration(options.ConnectTimeout), // 🔥 P-Box(P0): 落地此前被忽略的 connect_timeout
		healthURL:                    options.HealthURL,                     // 🔥 P-Box(P1): 在用节点主动健康检查
		healthInterval:               time.Duration(options.HealthInterval),
		consecutiveFailures:          make([]atomic.Int32, len(options.Outbounds)),
		healthFailures:               make([]atomic.Int32, len(options.Outbounds)),
		lastActiveNano:               make([]atomic.Int64, len(options.Outbounds)),
		penaltyUntilNano:             make([]atomic.Int64, len(options.Outbounds)),
		verifyGap:                    1500 * time.Millisecond,
		passiveGrace:                 10 * time.Second,
		recoveryPenalty:              recoveryPenalty,
		recoveryConfirmGap:           2 * time.Second,
		interruptGroup:               interrupt.NewGroup(),
		interruptExternalConnections: options.InterruptExistConnections,
		close:                        make(chan struct{}),
		nodeSwitchWebhook:            options.NodeSwitchWebhook,
		allNodesFailedWebhook:        options.AllNodesFailedWebhook,
		webhookToken:                 options.WebhookToken,
	}, nil
}

// 🔥 P-Box(防误切): 标记节点"确有活性"。调用者需持有 f.access（与 consecutiveFailures 的读写保持同一把锁）。
func (f *Failover) markActiveLocked(idx int) {
	if idx >= 0 && idx < len(f.lastActiveNano) {
		f.lastActiveNano[idx].Store(time.Now().UnixNano())
	}
}

// 🔥 P-Box(防误切): 节点是否在 passiveGrace 宽限窗口内有过活性。有=不应把零星早关/单次拨失败判为节点故障。
//
//	调用者需持有 f.access。
func (f *Failover) recentlyActiveLocked(idx int) bool {
	if idx < 0 || idx >= len(f.lastActiveNano) {
		return false
	}
	ts := f.lastActiveNano[idx].Load()
	if ts == 0 {
		return false
	}
	return time.Since(time.Unix(0, ts)) < f.passiveGrace
}

// 🔥 P-Box(防抖动): 节点当前是否处于"回切惩罚"窗口内。调用者需持有 f.access。
func (f *Failover) inRecoveryPenaltyLocked(idx int) bool {
	if idx < 0 || idx >= len(f.penaltyUntilNano) {
		return false
	}
	until := f.penaltyUntilNano[idx].Load()
	return until != 0 && time.Now().UnixNano() < until
}

func (f *Failover) Network() []string {
	selected := f.getSelected()
	if selected == nil {
		return []string{N.NetworkTCP, N.NetworkUDP}
	}
	return selected.Network()
}

func (f *Failover) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	scope.Add(f.Close)
	f.outbounds = make([]adapter.Outbound, 0, len(f.tags))
	for i, tag := range f.tags {
		detour, loaded := f.outboundManager.Outbound(tag)
		if !loaded {
			return E.New("outbound ", i, " not found: ", tag)
		}
		f.outbounds = append(f.outbounds, detour)
	}

	f.selected.Store(0)
	f.started = true

	// 🔥 P-Box(防误切): 给启动时在用的主节点(idx 0)一个活性起点，避免"冷启动尚无流量→lastActive=0→
	//   宽限失效→开局的零星早关连接被计为故障"导致启动后立刻误切一次。首个真实连接会持续刷新此时间。
	f.access.Lock()
	f.markActiveLocked(0)
	f.access.Unlock()

	// 🔥 启动主节点恢复检测（使用 WaitGroup 跟踪）
	f.recoveryTicker = time.NewTicker(f.recoveryInterval)
	f.wg.Add(1)
	go f.recoveryCheckLoop()

	// 🔥 P-Box(P1): 在用节点主动健康检查——仅当 health_url 非空且 health_interval>0 时启用；
	//   否则完全维持原被动切换行为（零回归）。治「连上但黑洞/超高延迟不触发切换」。
	if f.healthURL != "" && f.healthInterval > 0 {
		f.healthTicker = time.NewTicker(f.healthInterval)
		f.wg.Add(1)
		go f.healthCheckLoop()
		f.logger.Info("failover active health check enabled, interval=", f.healthInterval)
	}

	f.logger.Info("failover started size=", len(f.outbounds), " threshold=", f.maxFailures, " timeout=", f.connectTimeout, " active=", f.healthTicker != nil, " recovery=", f.recoveryInterval)
	return nil
}

func (f *Failover) Close() error {
	f.closeOnce.Do(func() {
		// 🔥 1. 取消 context，通知所有操作停止
		if f.cancel != nil {
			f.cancel()
		}

		// 🔥 2. 关闭 close channel
		close(f.close)

		// 🔥 3. 停止 ticker，并在同一临界区内置位 closing。
		//    必须在下面 wg.Wait() 之前完成：closing 置位后，任何持有 f.access 的调用方
		//    都不会再 wg.Add(1)，从而保证 Wait 期间计数不会从 0 被重新拉起。
		f.access.Lock()
		f.closing = true
		if f.recoveryTicker != nil {
			f.recoveryTicker.Stop()
		}
		if f.healthTicker != nil { // 🔥 P-Box(P1): 一并停止健康检查 ticker
			f.healthTicker.Stop()
		}
		f.access.Unlock()

		// 🔥 4. 等待 goroutine 退出（最多等待 3 秒）
		done := make(chan struct{})
		go func() {
			f.wg.Wait()
			close(done)
		}()

		select {
		case <-done:
			f.logger.Debug("failover goroutine exited cleanly")
		case <-time.After(3 * time.Second):
			f.logger.Warn("failover goroutine exit timeout")
		}
	})
	return nil
}

func (f *Failover) Now() string {
	selected := f.getSelected()
	if selected == nil {
		tags := f.All()
		if len(tags) == 0 {
			return ""
		}
		return tags[0]
	}
	return selected.Tag()
}

func (f *Failover) All() []string {
	f.access.Lock()
	defer f.access.Unlock()
	return append([]string(nil), f.tags...)
}

func (f *Failover) getSelected() adapter.Outbound {
	f.access.Lock()
	defer f.access.Unlock()
	idx := int(f.selected.Load())
	if idx >= 0 && idx < len(f.outbounds) {
		return f.outbounds[idx]
	}
	return nil
}

func (f *Failover) withConnectTimeout(ctx context.Context) (context.Context, func()) {
	if f.connectTimeout <= 0 {
		return ctx, func() {}
	}
	dialCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	timer := time.AfterFunc(f.connectTimeout, func() { cancel(); close(done) })
	return dialCtx, func() {
		if !timer.Stop() {
			<-done
		}
	}
}

// candidatesLocked 返回从 currentIdx 之后开始、按优先级排列的可切换候选下标：
// 跳过失败计数已达阈值的、以及仍在回切惩罚窗口内的节点。只读，不改任何状态。
// 调用方必须持有 f.access。
// 🔥 P-Box
func (f *Failover) candidatesLocked(currentIdx int) []int {
	total := len(f.outbounds)
	candidates := make([]int, 0, total)
	for i := 1; i < total; i++ {
		nextIdx := (currentIdx + i) % total
		if nextIdx >= len(f.consecutiveFailures) || nextIdx >= len(f.tags) {
			continue
		}
		if int(f.consecutiveFailures[nextIdx].Load()) >= f.maxFailures {
			continue
		}
		// 🔥 修复: 跳过仍在回切惩罚窗口内的节点。
		//   此前 inRecoveryPenaltyLocked 只在 checkPrimaryRecovery 里被检查，切换路径完全无视它，
		//   penalty 形同虚设：A 故障切到 B 后，B 一失败就会立刻绕回刚被判故障的 A，正是它要防的乒乓抖动。
		if f.inRecoveryPenaltyLocked(nextIdx) {
			continue
		}
		candidates = append(candidates, nextIdx)
	}
	return candidates
}

// commitSwitchLocked 把选中节点从 fromIdx 切到 toIdx：打惩罚、清计数、中断旧连接、发通知。
// 调用方必须持有 f.access。
// 🔥 P-Box
func (f *Failover) commitSwitchLocked(fromIdx, toIdx int) {
	if toIdx < 0 || toIdx >= len(f.outbounds) || toIdx >= len(f.tags) || toIdx >= len(f.consecutiveFailures) {
		return
	}
	if int(f.selected.Load()) != fromIdx || int(f.selected.Load()) == toIdx {
		return
	}
	fromNode := "index " + strconv.Itoa(fromIdx)
	var failures int
	if fromIdx >= 0 && fromIdx < len(f.tags) {
		fromNode = f.tags[fromIdx]
	}
	if fromIdx >= 0 && fromIdx < len(f.consecutiveFailures) {
		// 🔥 P-Box(防抖动): 补齐切换前的失败次数用于通知（切换发生时 fromNode 已达 max_failures）。
		failures = int(max(f.consecutiveFailures[fromIdx].Load(), f.healthFailures[fromIdx].Load()))
	}
	toNode := f.tags[toIdx]
	f.epoch++
	f.selected.Store(int32(toIdx))

	// 🔥 P-Box(防抖动): 给刚被切走的节点打"回切惩罚"窗口，recovery 在此期间不把它切回来，杜绝乒乓抖动。
	if fromIdx >= 0 && fromIdx < len(f.penaltyUntilNano) {
		f.penaltyUntilNano[fromIdx].Store(time.Now().Add(f.recoveryPenalty).UnixNano())
	}
	// 🔥 P-Box(防误切): 切到的新节点给一个活性起点并清零其历史计数，避免切过去后被陈旧计数/中断抖动立刻再判失败。
	f.consecutiveFailures[toIdx].Store(0)
	if toIdx < len(f.healthFailures) {
		f.healthFailures[toIdx].Store(0)
	}
	f.markActiveLocked(toIdx)

	f.logger.Warn("switch idx=", fromIdx, " to=", toIdx, " failures=", failures, " penalty=", f.recoveryPenalty)
	f.interruptGroup.Interrupt(f.interruptExternalConnections)

	// 🔥 P-Box: 多平台通知（异步，不持锁）
	go f.notifyNodeSwitch(fromNode, toNode, "failover", failures)
}

// allNodesFailedLocked 处理"所有候选都不可用"：整体重置计数与惩罚窗口后回到最可能已恢复的节点。
// 调用方必须持有 f.access。
// 🔥 P-Box
func (f *Failover) allNodesFailedLocked(report failureReport) {
	// 所有节点都失败了：做一次完整重置后重试。
	// 🔥 修复: 挑「惩罚最早到期」的节点，而不是无条件回到 idx 0。
	//   idx 0 往往正是刚被判故障、仍在惩罚窗口里的那个；硬回它会立刻再失败一轮并再次走到本分支，
	//   导致全挂通知被反复发出（P-Box 侧会据此触发整套全挂自愈：刷订阅→批量测速→改写默认/备用→重启）。
	//   惩罚到期时间最早 == 距上次故障最久 == 最可能已恢复。
	bestIdx := 0
	if len(f.penaltyUntilNano) == len(f.outbounds) && len(f.outbounds) > 0 {
		earliest := f.penaltyUntilNano[0].Load()
		for i := 1; i < len(f.outbounds); i++ {
			if until := f.penaltyUntilNano[i].Load(); until < earliest {
				earliest = until
				bestIdx = i
			}
		}
	}

	f.logger.Error("all outbounds verified down; reset index=", bestIdx)
	for i := range f.consecutiveFailures {
		f.consecutiveFailures[i].Store(0)
	}
	for i := range f.healthFailures {
		f.healthFailures[i].Store(0)
	}
	// 计数已整体重置，惩罚窗口必须一并清除：否则下次切换会因「所有候选都在惩罚中」
	// 而被上面新增的 penalty 检查全部跳过，立刻再次落到本分支，形成空转。
	for i := range f.penaltyUntilNano {
		f.penaltyUntilNano[i].Store(0)
	}
	f.epoch++
	f.selected.Store(int32(bestIdx))
	// 注意: 此处【不】调用 markActiveLocked。
	//   lastActiveNano 的语义是「最近一次确有成功活性」，而本分支刚确认所有节点都失败；
	//   标记活性会让 DialContext 里的 recentlyActiveLocked 在随后 passiveGrace(10s) 内
	//   吞掉全部失败计数 —— 等于对已知故障的节点关闭 10 秒被动检测。
	//   去抖由上面的计数整体重置提供（需再累计 maxFailures 次失败才会重回本分支），已经足够。
	f.interruptGroup.Interrupt(f.interruptExternalConnections)

	// 🔥 P-Box: 通知所有节点都失败了（异步，不持锁）
	go f.notifyAllNodesFailed(report)
}

// 主节点恢复检测循环
func (f *Failover) recoveryCheckLoop() {
	defer f.wg.Done() // 🔥 确保退出时通知 WaitGroup

	for {
		select {
		case <-f.close:
			f.logger.Debug("recovery check loop exiting (close signal)")
			return
		case <-f.ctx.Done():
			f.logger.Debug("recovery check loop exiting (context canceled)")
			return
		case <-f.recoveryTicker.C:
			// 🔥 检查 context 是否已取消
			if f.ctx.Err() != nil {
				return
			}
			f.checkPrimaryRecovery()
		}
	}
}

// probeStable 连续两次探测都通过才算恢复。与切走前的 probeHealthyTolerant（任一次通过即健康）方向相反：
// 回切是主动放弃一个正在工作的节点，偶尔通一次的默认节点不值得冒这个险。
func (f *Failover) probeStable(node adapter.Outbound) bool {
	if !f.probeHealthy(node) {
		return false
	}
	select {
	case <-time.After(f.recoveryConfirmGap):
	case <-f.ctx.Done():
		return false
	case <-f.close:
		return false
	}
	return f.probeHealthy(node)
}

// 🔥 P-Box(P1): 恢复探测——不再只探主节点，而是从最优先(index 0)起依次探测【所有比当前在用更优先】的节点，
//
//	第一个恢复的（最优先者）即回切，实现「中途恢复的备用节点也纳入探测 + 按优先级回切」，名副其实的智能选优。
func (f *Failover) checkPrimaryRecovery() {
	if f.ctx.Err() != nil {
		return
	}

	currentIdx := int(f.selected.Load())
	f.access.Lock()
	if f.outage {
		f.verifyLocked(currentIdx, "outage_recovery")
		f.access.Unlock()
		return
	}
	f.access.Unlock()
	if currentIdx == 0 {
		return // 已经在使用主节点（最优先），无需回切
	}

	// 持锁快照「比当前更优先」的候选（0..currentIdx-1），避免与 AddMember/RemoveMember 并发读写竞争。
	f.access.Lock()
	epoch := f.epoch
	if int(f.selected.Load()) != currentIdx {
		f.access.Unlock()
		return
	}
	n := len(f.outbounds)
	if n == 0 {
		f.access.Unlock()
		return
	}
	limit := currentIdx
	if limit > n {
		limit = n
	}
	candidates := make([]adapter.Outbound, limit)
	copy(candidates, f.outbounds[:limit])
	// 🔥 修复: 惩罚状态必须与 candidates 在【同一把锁】内取快照。
	//   原实现解锁后才在循环里按当前下标查 inRecoveryPenaltyLocked(i)，
	//   期间若发生 AddMember/RemoveMember，candidates[i]（旧快照）与 penaltyUntilNano[i]（新下标）
	//   就不是同一个节点了 —— 探测的是甲，惩罚状态查的是乙。
	inPenalty := make([]bool, limit)
	for i := 0; i < limit; i++ {
		inPenalty[i] = f.inRecoveryPenaltyLocked(i)
	}
	f.access.Unlock()

	for i := 0; i < len(candidates); i++ {
		// 🔥 P-Box(防抖动): 仍在"回切惩罚"窗口内的节点跳过——它刚因故障被切走，现在探测健康也先不切回，
		//   避免"切走→秒切回→又失败"的乒乓抖动。窗口结束后若仍健康自然会回切。
		if inPenalty[i] {
			continue
		}
		if !f.probeStable(candidates[i]) {
			continue
		}
		// 命中最优先的健康节点：仅当它仍比当前在用更优先、且下标仍指向同一节点才回切（探测期间可能已变化）。
		f.access.Lock()
		cur := int(f.selected.Load())
		if !f.closing && epoch == f.epoch && !f.inRecoveryPenaltyLocked(i) && i < cur && i < len(f.consecutiveFailures) && i < len(f.outbounds) && f.outbounds[i] == candidates[i] {
			fromTag := "index " + strconv.Itoa(cur)
			if cur < len(f.tags) {
				fromTag = f.tags[cur]
			}
			f.epoch++
			f.outage = false
			f.selected.Store(int32(i))
			f.consecutiveFailures[i].Store(0)
			if i < len(f.healthFailures) {
				f.healthFailures[i].Store(0)
			}
			f.markActiveLocked(i)
			if i < len(f.penaltyUntilNano) {
				f.penaltyUntilNano[i].Store(0) // 回切成功即清除惩罚
			}
			tag := candidates[i].Tag()
			f.access.Unlock()
			f.logger.Info("recovery idx=", cur, " to=", i, " verified twice")
			f.interruptGroup.Interrupt(f.interruptExternalConnections)
			go f.notifyNodeSwitch(fromTag, tag, "recovery", 0)
		} else {
			f.access.Unlock()
		}
		return // 已切到最优先的健康节点，本轮结束
	}
}

// 🔥 P-Box(P1): 在用节点主动健康检查循环（与 recoveryCheckLoop 同结构，仅 health_url+interval 配置时启用）。
func (f *Failover) healthCheckLoop() {
	defer f.wg.Done()
	for {
		select {
		case <-f.close:
			f.logger.Debug("health check loop exiting (close signal)")
			return
		case <-f.ctx.Done():
			f.logger.Debug("health check loop exiting (context canceled)")
			return
		case <-f.healthTicker.C:
			if f.ctx.Err() != nil {
				return
			}
			f.checkCurrentHealth()
		}
	}
}

// 🔥 P-Box(P1): 对【当前在用节点】做一次 urltest；失败累计到 max_failures 即主动切换。
//
//	治「连上、握手过了、之后数据静默黑洞/超高延迟(>5s)」——被动路径永远发现不了这种劣化。
func (f *Failover) checkCurrentHealth() {
	if f.ctx.Err() != nil {
		return
	}
	f.access.Lock()
	idx := int(f.selected.Load())
	if idx < 0 || idx >= len(f.outbounds) {
		f.access.Unlock()
		return
	}
	epoch := f.epoch
	current := f.outbounds[idx]
	f.access.Unlock()

	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	_, err := urltest.URLTest(ctx, f.healthURL, current)
	cancel()
	if f.ctx.Err() != nil {
		return
	}

	f.access.Lock()
	defer f.access.Unlock()
	// 探测期间可能已切换/成员变更 → 重校验索引与身份，避免错标到别的节点。
	if f.closing || f.epoch != epoch || idx != int(f.selected.Load()) || idx >= len(f.consecutiveFailures) || idx >= len(f.healthFailures) ||
		idx >= len(f.outbounds) || f.outbounds[idx] != current {
		return
	}
	if err != nil && shouldCountFailure(err) {
		// 🔥 P-Box 修复: 用独立的 healthFailures 计数，不再与被动路径共用 consecutiveFailures。
		//   共用时只要节点上还有流量（拨号成功、连接存活≥5s 都会把它 Store(0)），
		//   主动探测每周期 +1 的计数就会被立刻抹掉，永远达不到 max_failures ——
		//   而"连上了、之后数据静默黑洞"正是本检查唯一想治的场景。
		failures := f.healthFailures[idx].Add(1)
		f.logger.Warn("idx=", idx, " health check failed (", failures, "/", f.maxFailures, "): ", failureClass(err))
		if int(failures) >= f.maxFailures {
			f.verifyLocked(idx, "health") // 已持有 f.access.Lock
		}
	} else if err != nil {
		// 探测被自身取消(如关闭/重载)，非节点故障，不计数。
		f.logger.Debug("outbound ", current.Tag(), " health check canceled by self, not counting: ", failureClass(err))
	} else {
		// 主动探测成功 = 节点确有活性（权威信号）→ 重置计数 + 刷新活性时间。
		// 只有主动探测成功才清主动计数；被动路径的活性不得清它。
		f.outage = false
		f.healthFailures[idx].Store(0)
		f.consecutiveFailures[idx].Store(0)
		f.markActiveLocked(idx)
	}
}

func (f *Failover) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = interrupt.ContextWithIsExternalConnection(ctx, true)
	// 🔥 P-Box 修复: 持锁读取 outbounds
	f.access.Lock()
	idx := int(f.selected.Load())
	if idx >= len(f.outbounds) {
		f.access.Unlock()
		N.CloseOnHandshakeFailure(conn, onClose, E.New("no available outbound"))
		return
	}
	epoch := f.epoch
	selected := f.outbounds[idx]
	tracked := &routeTracker{}
	f.access.Unlock()

	// 🔥 P-Box: 包装 onClose 以检测握手失败并触发切换
	// [P1-1 修复] 回调中加锁 + 越界检查，防止 RemoveMember 后旧索引越界 panic
	startTime := time.Now()
	var closeOnce sync.Once
	wrappedOnClose := N.CloseHandlerFunc(func(it error) {
		closeOnce.Do(func() {
			if onClose != nil {
				defer onClose(it)
			}
			f.access.Lock()
			defer f.access.Unlock()
			if f.closing || f.epoch != epoch || idx >= len(f.consecutiveFailures) || ctx.Err() != nil || !tracked.connected.Load() {
				return
			}
			if it != nil && time.Since(startTime) < 5*time.Second {
				// 连接在 5 秒内因错误关闭。
				if !shouldCountFailure(it) {
					// 🔥 P-Box(核心修复): 自身 interrupt 关闭(use of closed network connection)/客户端取消 → 非节点故障。
					//   这是 interrupt_exist_connections=true 造成的自激振荡源头，绝不能计数。
					f.logger.Debug("outbound ", selected.Tag(), " early close by self/client (not a node failure), ignored: ", failureClass(it))
				} else if f.recentlyActiveLocked(idx) {
					// 🔥 P-Box(防误切): 节点近期有成功活性，这条早关多半是目的地 RST/取消等正常抖动，不计。
					f.logger.Debug("outbound ", selected.Tag(), " early close ignored (node recently active): ", failureClass(it))
				} else {
					failures := f.consecutiveFailures[idx].Add(1)
					f.logger.Warn("idx=", idx, " connection failed (Ex) (", failures, "/", f.maxFailures, "): ", failureClass(it))
					if int(failures) >= f.maxFailures {
						// 🔥 P-Box(根治抖动): 达阈值不直接切，先主动探测确认节点是否真挂（详见 verifyLocked）。
						f.verifyLocked(idx, "early_"+failureClass(it))
					}
				}
			} else if time.Since(startTime) >= 5*time.Second {
				// 存活超过宽限的关闭(it==nil) 或 连接存活≥5s：均视为节点确有活性 → 重置失败计数 + 刷新活性时间。
				f.consecutiveFailures[idx].Store(0)
				f.markActiveLocked(idx)
			}

		})
	})

	if outboundHandler, isHandler := selected.(adapter.ConnectionHandler); isHandler {
		tracked.connected.Store(true)
		outboundHandler.NewConnection(ctx, conn, metadata, wrappedOnClose)
	} else {
		f.connection.NewConnection(context.WithValue(ctx, routeTrackerKey{}, tracked), f, conn, metadata, wrappedOnClose)
	}
}

func (f *Failover) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = interrupt.ContextWithIsExternalConnection(ctx, true)
	// 🔥 P-Box 修复: 持锁读取 outbounds
	f.access.Lock()
	idx := int(f.selected.Load())
	if idx >= len(f.outbounds) {
		f.access.Unlock()
		N.CloseOnHandshakeFailure(conn, onClose, E.New("no available outbound"))
		return
	}
	epoch := f.epoch
	selected := f.outbounds[idx]
	tracked := &routeTracker{}
	f.access.Unlock()

	// 🔥 P-Box: 包装 onClose 以检测握手失败
	// [P1-1 修复] 回调中加锁 + 越界检查
	startTime := time.Now()
	var closeOnce sync.Once
	wrappedOnClose := N.CloseHandlerFunc(func(it error) {
		closeOnce.Do(func() {
			if onClose != nil {
				defer onClose(it)
			}
			f.access.Lock()
			defer f.access.Unlock()
			if f.closing || f.epoch != epoch || idx >= len(f.consecutiveFailures) || ctx.Err() != nil || !tracked.connected.Load() {
				return
			}
			if it != nil && time.Since(startTime) < 5*time.Second {
				if !shouldCountFailure(it) {
					// 🔥 P-Box(核心修复): 自身/客户端造成的关闭，非节点故障，忽略。
					f.logger.Debug("outbound ", selected.Tag(), " packet early close by self/client (not a node failure), ignored: ", failureClass(it))
				} else if f.recentlyActiveLocked(idx) {
					// 🔥 P-Box(防误切): 同 NewConnectionEx——节点近期有成功活性则不把早关连接判为节点故障。
					f.logger.Debug("outbound ", selected.Tag(), " packet early close ignored (node recently active): ", failureClass(it))
				} else {
					failures := f.consecutiveFailures[idx].Add(1)
					f.logger.Warn("idx=", idx, " packet connection failed (Ex) (", failures, "/", f.maxFailures, "): ", failureClass(it))
					if int(failures) >= f.maxFailures {
						// 🔥 P-Box(根治抖动): 达阈值先主动探测确认，避免误切健康节点。
						f.verifyLocked(idx, "early_"+failureClass(it))
					}
				}
			} else if time.Since(startTime) >= 5*time.Second {
				// 存活超过宽限的关闭 或 连接存活≥5s：视为节点确有活性。
				f.consecutiveFailures[idx].Store(0)
				f.markActiveLocked(idx)
			}

		})
	})

	if outboundHandler, isHandler := selected.(adapter.PacketConnectionHandler); isHandler {
		tracked.connected.Store(true)
		outboundHandler.NewPacketConnection(ctx, conn, metadata, wrappedOnClose)
	} else {
		f.connection.NewPacketConnection(context.WithValue(ctx, routeTrackerKey{}, tracked), f, conn, metadata, wrappedOnClose)
	}
}
