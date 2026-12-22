package dns

// 🔥 P-Box: DNS Router 扩展方法 (Lookup + 缓存 + 统计 + 配置 + Fallback)
// 从 router.go 拆分，保持单文件 ≤600 行

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"

	mDNS "github.com/miekg/dns"
)

// P-Box 魔改: GetAPICacheEntries 获取 DNS 缓存条目 (用于 API)
func (r *Router) GetAPICacheEntries() []APICacheEntry {
	if r.client == nil {
		return []APICacheEntry{}
	}
	// 类型断言获取具体的 Client 实例
	if client, ok := r.client.(*Client); ok {
		return client.GetAPICacheEntries()
	}
	return []APICacheEntry{}
}

// P-Box 魔改: GetCacheEntriesJSON 获取 DNS 缓存条目 (JSON 格式，用于 Clash API)
func (r *Router) GetCacheEntriesJSON() ([]byte, error) {
	entries := r.GetAPICacheEntries()
	return json.Marshal(entries)
}

func (r *Router) GetDNSStats() (total, success, cached int64) {
	cached = r.cachedQueries.Load()
	success = r.successQueries.Load()
	total = r.totalQueries.Load()
	// 调试日志
	if total > 0 {
		r.logger.Debug("DNS stats: total=", total, ", success=", success, ", cached=", cached)
	}
	return total, success, cached
}

// P-Box 魔改: recordCacheHit 记录缓存命中历史
func (r *Router) recordCacheHit(domain string, qtype uint16) {
	r.cacheHitHistoryLock.Lock()
	defer r.cacheHitHistoryLock.Unlock()

	// 添加新记录
	record := CacheHitRecord{
		Domain:    FqdnToDomain(domain),
		Type:      mDNS.TypeToString[qtype],
		Timestamp: time.Now().Unix(),
	}

	// 保留最近 100 条记录
	r.cacheHitHistory = append(r.cacheHitHistory, record)
	if len(r.cacheHitHistory) > 100 {
		r.cacheHitHistory = r.cacheHitHistory[len(r.cacheHitHistory)-100:]
	}
}

// P-Box 魔改: GetCacheHitHistory 获取缓存命中历史
func (r *Router) GetCacheHitHistory() []CacheHitRecord {
	r.cacheHitHistoryLock.RLock()
	defer r.cacheHitHistoryLock.RUnlock()

	// 返回副本（倒序，最新的在前）
	result := make([]CacheHitRecord, len(r.cacheHitHistory))
	for i, j := 0, len(r.cacheHitHistory)-1; j >= 0; i, j = i+1, j-1 {
		result[i] = r.cacheHitHistory[j]
	}
	return result
}

// P-Box 魔改: GetCacheHitHistoryJSON 获取缓存命中历史 (JSON 格式)
func (r *Router) GetCacheHitHistoryJSON() ([]byte, error) {
	history := r.GetCacheHitHistory()
	return json.Marshal(history)
}

// queryTimeout 返回单次 DNS 查询超时，与 client.Exchange 内部使用的一致。
// 🔥 P-Box: 供魔改旁路给自己加超时，避免绕过 client 后落到无 deadline 的入站 ctx 上。
func (r *Router) queryTimeout() time.Duration {
	if r.clientImpl != nil && r.clientImpl.Timeout() > 0 {
		return r.clientImpl.Timeout()
	}
	return C.DNSTimeout
}

// dnsFamilyBase 取 DNS 服务器 tag 的族名：去掉结尾的 `-<数字>` 序号后缀。
// dns-cn / dns-cn-2 / dns-cn-3 同属 "dns-cn" 族；dns-proxy / dns-proxy-2 同属 "dns-proxy" 族。
// 无序号后缀的 tag 其族名即自身，因此主服务器与其编号副本天然同族。
func dnsFamilyBase(tag string) string {
	idx := strings.LastIndexByte(tag, '-')
	if idx <= 0 || idx == len(tag)-1 {
		return tag
	}
	for _, c := range tag[idx+1:] {
		if c < '0' || c > '9' {
			return tag
		}
	}
	return tag[:idx]
}

// 🔥 P-Box 修复(GeoIP 判据用反): geoIPApplicable 报告该次应答能否用 geoip_code 判定污染。
//
// GeoIP 检测的语义是「结果 IP 不属于 geoip_code 指定的国家就算污染」，这只有在
// 【该查询本来就应当解析到那个国家】时才成立 —— 也就是走直连 DNS 的国内域名。
// 而污染 fallback 的触发条件是 rule == nil，走的恰恰是 final（通常是 dns-proxy 这类境外
// DNS），境外域名解析出境外 IP 是完全正常的。若不加区分，配上 geoip_code=CN 会把每一个
// 境外域名都判成污染并触发 fallback 重查，既拖慢解析又可能把正确结果换掉。
//
// 因此只对「直连族」的上游启用 GeoIP 判定：与 dns-local / dns-cn / dns-resolver 同族者。
// 判不出归属就返回 false，宁可不判也不误判。
func (r *Router) geoIPApplicable(transport adapter.DNSTransport) bool {
	if transport == nil {
		return false
	}
	return geoIPForTag(transport.Tag())
}
func geoIPForTag(tag string) bool {
	switch dnsFamilyBase(tag) {
	case "dns-cn", "dns-local", "dns-resolver", "dns-direct":
		return true
	default:
		return false
	}
}

// sameFamilyFallbackAvailable 报告该 transport 是否具备同族回退条件（开关已开、非 FakeIP、存在同族备用）。
func (r *Router) sameFamilyFallbackAvailable(transport adapter.DNSTransport) bool {
	if !r.sameFamilyFallback || transport == nil || transport.Type() == C.DNSTypeFakeIP {
		return false
	}
	return len(r.sameFamilyTransports(transport)) > 0
}

// 🔥 P-Box 修复(DNS 单点故障): sameFamilyTransports 返回与 primary 同族的备用 transport，
// 按配置顺序排列，不含 primary 自身与 FakeIP（FakeIP 是本地合成应答，用作备份会污染路由映射）。
func (r *Router) sameFamilyTransports(primary adapter.DNSTransport) []adapter.DNSTransport {
	if r.transport == nil || primary == nil {
		return nil
	}
	base := dnsFamilyBase(primary.Tag())
	var siblings []adapter.DNSTransport
	for _, t := range r.transport.Transports() {
		if t == nil || t.Tag() == primary.Tag() || t.Type() == C.DNSTypeFakeIP {
			continue
		}
		if dnsFamilyBase(t.Tag()) == base {
			siblings = append(siblings, t)
		}
	}
	return siblings
}

// Reserve fallback transports only on default queries. Matched rules keep the full family.
type reservedFallback struct{}

func (r *Router) querySiblings(ctx context.Context, primary adapter.DNSTransport) []adapter.DNSTransport {
	siblings := r.sameFamilyTransports(primary)
	tags, _ := ctx.Value(reservedFallback{}).([]string)
	out := siblings[:0]
	for _, t := range siblings {
		if !slices.Contains(tags, t.Tag()) {
			out = append(out, t)
		}
	}
	return out
}

func (r *Router) fallbackTargets(primary adapter.DNSTransport) []string {
	var tags []string
	for _, tag := range r.fallbackServerTags {
		if tag == primary.Tag() {
			siblings := r.sameFamilyTransports(primary)
			if len(siblings) == 0 {
				continue
			}
			tag = siblings[len(siblings)-1].Tag()
		}
		if !slices.Contains(tags, tag) {
			tags = append(tags, tag)
		}
	}
	return tags
}

// 同族熔断参数：连续失败达 dnsUnhealthyThreshold 次即判定上游失效，冷却 dnsUnhealthyCooldown。
// 冷却期内该上游被跳过，查询直接走同族备用 —— 否则每一次查询都要先白白耗尽一整个超时，
// 上游静默丢包（DoH 被墙即典型）时客户端会在放弃前一直拿不到应答，等同于整类域名全断。
const (
	dnsUnhealthyThreshold = 2
	dnsUnhealthyCooldown  = 30 * time.Second
)

// markTransportHealth 记录一次查询结果：成功则清零失败计数并解除冷却，失败则累加并在达阈值时进入冷却。
func (r *Router) markTransportHealth(tag string, ok bool) {
	r.healthMu.Lock()
	defer r.healthMu.Unlock()
	if r.transportHealth == nil {
		r.transportHealth = make(map[string]*dnsTransportHealth)
	}
	state := r.transportHealth[tag]
	if state == nil {
		state = &dnsTransportHealth{}
		r.transportHealth[tag] = state
	}
	if ok {
		state.failures = 0
		state.unhealthyUntil = time.Time{}
		return
	}
	state.failures++
	if state.failures >= dnsUnhealthyThreshold {
		state.unhealthyUntil = time.Now().Add(dnsUnhealthyCooldown)
	}
}

// transportUnhealthy 判断上游是否处于熔断冷却期内。
func (r *Router) transportUnhealthy(tag string) bool {
	r.healthMu.Lock()
	defer r.healthMu.Unlock()
	state := r.transportHealth[tag]
	return state != nil && !state.unhealthyUntil.IsZero() && time.Now().Before(state.unhealthyUntil)
}

// 🔥 P-Box: exchangeFamilyRace —— 主服务器与同族备用【一起】并发查询，第一个权威应答胜出。
//
// 这是「并发竞速」的安全实现。旧版竞速取的是配置里前 N 个非 FakeIP transport，会把直连的
// dns-cn 和走代理的 dns-proxy 混在一起赛跑：国内 DNS 延迟低必然抢答，漏网的境外域名于是
// 拿到国内/被污染的 IP，路由侧再按 geoip-cn 误判直连 —— 那次事故之后整条旁路被移除。
// 现在只在【同族】内竞速：同族服务器出自同一份配置分组、走同一出站、属同一信任级，谁先应答
// 都不改变分流语义，因此可以放心提速，也不必再像旧版那样用 rule == nil 把规则命中的查询挡在外面。
//
// 每一路都走 client.Exchange，因此缓存、strategy、client_subnet、报文 Id 还原全部保留 ——
// 缓存命中时各路都会立即返回，不会额外产生网络请求；只有真正回源时才会并发打到多台上游。
func (r *Router) exchangeFamilyRace(ctx context.Context, primary adapter.DNSTransport, message *mDNS.Msg, options adapter.DNSQueryOptions) (*mDNS.Msg, bool) {
	siblings := r.querySiblings(ctx, primary)
	if len(siblings) == 0 {
		return nil, false
	}
	// 参赛者 = 主 + 同族备用，数量受 concurrent_count 约束（含主服务器）。
	racers := append([]adapter.DNSTransport{primary}, siblings...)
	if r.concurrentCount > 0 && len(racers) > r.concurrentCount {
		racers = racers[:r.concurrentCount]
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type raceResult struct {
		msg *mDNS.Msg
		tag string
	}
	results := make(chan raceResult, len(racers))
	for _, transport := range racers {
		// 各传输层发包前只做浅拷贝，Extra 里的 *dns.OPT 是共享指针，并发共用同一 message
		// 会在打包时构成写-写竞争，故每路一份独立副本。
		query := message.Copy()
		go func(transport adapter.DNSTransport, query *mDNS.Msg) {
			defer func() {
				if rec := recover(); rec != nil {
					results <- raceResult{tag: transport.Tag()}
				}
			}()
			msg, err := r.client.Exchange(raceCtx, transport, query, options, nil)
			if err != nil || msg == nil || (msg.Rcode != mDNS.RcodeSuccess && msg.Rcode != mDNS.RcodeNameError) {
				results <- raceResult{tag: transport.Tag()}
				return
			}
			results <- raceResult{msg: msg, tag: transport.Tag()}
		}(transport, query)
	}

	var firstNX *mDNS.Msg
	for range racers {
		select {
		case result := <-results:
			if result.msg == nil {
				continue
			}
			if result.msg.Rcode == mDNS.RcodeSuccess {
				r.concurrentRaced.Add(1)
				r.logger.DebugContext(ctx, "family race answered for ", FormatQuestion(message.Question[0].String()), " by ", result.tag)
				result.msg.Id = message.Id
				return result.msg, true
			}
			if result.msg.Rcode == mDNS.RcodeNameError && firstNX == nil {
				firstNX = result.msg
			}
		case <-ctx.Done():
			if firstNX != nil {
				r.concurrentRaced.Add(1)
				firstNX.Id = message.Id
				return firstNX, true
			}
			return nil, false
		}
	}
	if firstNX != nil {
		r.concurrentRaced.Add(1)
		firstNX.Id = message.Id
		return firstNX, true
	}
	return nil, false
}

// 🔥 P-Box 修复(DNS 单点故障): exchangeSameFamily 并发查询同族备用服务器，第一个权威应答胜出。
//
// 与「跨族竞速」的本质区别：参与竞速的只有同族服务器（同一份配置分组、同一出站、同一信任级），
// 因此既不会让低延迟的国内 DNS 抢答境外域名，也不会让代理 DNS 覆盖用户显式指定的分流规则 ——
// 可用性提升，分流语义不变。族内并发而非串行，是因为串行会把每台的超时逐个累加，
// 主查询已经耗掉一个超时之后再串行等下去，客户端早已放弃。
//
// 走 client.Exchange 而非 transport.Exchange，以复用超时/缓存/报文 Id 还原/EDNS 调和。
func (r *Router) exchangeSameFamily(ctx context.Context, primary adapter.DNSTransport, message *mDNS.Msg, options adapter.DNSQueryOptions) (*mDNS.Msg, bool) {
	siblings := r.querySiblings(ctx, primary)
	if len(siblings) == 0 {
		return nil, false
	}
	// 主查询失败往往正是因为耗尽了它自己的超时，此时外层 ctx 多半已到期，
	// 直接复用会让备用查询必然失败。剥离取消信号后另给一份完整超时。
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.queryTimeout())
	defer cancel()

	type familyResult struct {
		msg *mDNS.Msg
		tag string
	}
	results := make(chan familyResult, len(siblings))
	for _, transport := range siblings {
		// 各传输层发包前只做 `exMessage := *message` 浅拷贝，Extra 里的 *dns.OPT 是共享指针，
		// miekg/dns 打包时会写 opt.Hdr.Ttl —— 并发共用同一 message 即构成写-写竞争。
		query := message.Copy()
		go func(transport adapter.DNSTransport, query *mDNS.Msg) {
			defer func() {
				if rec := recover(); rec != nil {
					results <- familyResult{tag: transport.Tag()}
				}
			}()
			msg, err := r.client.Exchange(ctx, transport, query, options, nil)
			// NXDOMAIN 与 NOERROR 同为权威应答，都算成功；其余 rcode 视为该上游未能作答。
			if err != nil || msg == nil || (msg.Rcode != mDNS.RcodeSuccess && msg.Rcode != mDNS.RcodeNameError) {
				r.markTransportHealth(transport.Tag(), false)
				results <- familyResult{tag: transport.Tag()}
				return
			}
			r.markTransportHealth(transport.Tag(), true)
			results <- familyResult{msg: msg, tag: transport.Tag()}
		}(transport, query)
	}

	var firstNX *mDNS.Msg
	for range siblings {
		select {
		case result := <-results:
			if result.msg == nil {
				continue
			}
			if result.msg.Rcode == mDNS.RcodeSuccess {
				r.fallbackTriggered.Add(1)
				r.logger.DebugContext(ctx, "same-family fallback answered for ", FormatQuestion(message.Question[0].String()), " from ", result.tag)
				result.msg.Id = message.Id
				return result.msg, true
			}
			if result.msg.Rcode == mDNS.RcodeNameError && firstNX == nil {
				firstNX = result.msg
			}
		case <-ctx.Done():
			if firstNX != nil {
				r.fallbackTriggered.Add(1)
				firstNX.Id = message.Id
				return firstNX, true
			}
			return nil, false
		}
	}
	if firstNX != nil {
		r.fallbackTriggered.Add(1)
		firstNX.Id = message.Id
		return firstNX, true
	}
	return nil, false
}

// P-Box 魔改: exchangeFallback 使用 Fallback 服务器查询
func (r *Router) exchangeFallback(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions) (*mDNS.Msg, error) {
	if len(r.fallbackServerTags) == 0 {
		return nil, E.New("no fallback servers configured")
	}

	// P-Box 魔改: 防止空指针 panic
	if r.transport == nil {
		return nil, E.New("transport manager is nil")
	}

	// 获取 Fallback transports
	var fallbackTransports []adapter.DNSTransport
	tags, ok := ctx.Value(reservedFallback{}).([]string)
	if !ok {
		tags = r.fallbackServerTags
	}
	for _, tag := range tags {
		transport, loaded := r.transport.Transport(tag)
		if loaded && transport != nil {
			fallbackTransports = append(fallbackTransports, transport)
		} else {
			r.logger.Warn("fallback server not found: ", tag)
		}
	}

	if len(fallbackTransports) == 0 {
		return nil, E.New("no valid fallback transports available")
	}

	// 🔥 修复(挂死): 本函数此前直连 transport.Exchange，既绕过 client.Exchange 的
	//   context.WithTimeout(c.timeout)，也绕过其报文 Id 还原 / stripDNSPadding /
	//   EDNS 调和 / TTL 归一 / 缓存读写。入站 DNS 的 ctx 是连接级的、没有 deadline，
	//   fallback 上游一旦丢包，整个查询 goroutine 会永久挂起直到 UDP 会话超时。
	//   现统一改走 client.Exchange，并在入口给整个 fallback 过程加一道总超时。
	//
	//   顺带解决：污染 fallback 的应答此前从不入缓存，同一域名每查一次就要重新走一趟
	//   fallback 网络往返；走 client.Exchange 后按 fallback transport 正常缓存。
	ctx, cancel := context.WithTimeout(ctx, r.queryTimeout())
	defer cancel()

	// 顺序查询 Fallback 服务器。
	// 注意: 这里不再按 r.concurrent 切换并发/顺序两套路径 —— 并发路径绕过 client.Exchange
	// 且只有它带超时，两条路径行为不一致正是上面挂死问题的来源。
	var lastErr error
	for _, transport := range fallbackTransports {
		msg, err := r.client.Exchange(ctx, transport, message, options, nil)
		// NXDOMAIN 是权威的"域名不存在"，与 NOERROR 同属有效应答，不应视为失败继续试下一个。
		if err == nil && msg != nil && (msg.Rcode == mDNS.RcodeSuccess || msg.Rcode == mDNS.RcodeNameError) {
			// A fallback is not trusted merely because it answered first.
			if r.fallbackFilter != nil && r.fallbackFilter.IsPollutedWithGeoIP(msg, r.geoIPApplicable(transport)) {
				lastErr = E.New("filtered fallback response from ", transport.Tag())
				continue
			}
			return msg, nil
		}
		if err != nil {
			lastErr = err
		}
		r.logger.DebugContext(ctx, "fallback query failed from ", transport.Tag(), ": ", err)
		if ctx.Err() != nil {
			break
		}
	}

	if lastErr != nil {
		return nil, E.Cause(lastErr, "all fallback queries failed")
	}
	return nil, E.New("all fallback queries failed")
}

// P-Box 魔改: exchangeWithFastFallback —— Fast Fallback（仅由 pboxExchange 在
// fallback_threshold > 0 且配置了 fallback_servers 时调用）。
//
// 语义：
//   - 主查询在阈值内返回（err == nil，含 NXDOMAIN 等正常应答）→ 原样返回，不启动 fallback（零额外开销，缓存命中即此路径）；
//   - 主查询超过阈值仍未返回、或在阈值内先行失败 → 并发启动 fallback 查询，主/备谁先成功用谁；
//   - 主备全败 → 返回主查询的 (msg, err)，与未开启 Fast Fallback 时的错误行为一致。
//
// 返回值 fromFallback=true 表示结果来自 fallback 服务器（调用方据此跳过污染检测的二次 fallback）。
// goroutine 安全：两条查询的结果 channel 均为带缓冲(1)，先返回后到达的结果直接入缓冲被 GC，不阻塞不泄漏；
// fallback 使用子 context，函数返回时 cancel，及时终止未完成的 fallback 查询。
func (r *Router) exchangeWithFastFallback(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions, primaryQuery func(context.Context, *mDNS.Msg) (*mDNS.Msg, error), threshold time.Duration) (*mDNS.Msg, bool, error) {
	type queryResult struct {
		msg *mDNS.Msg
		err error
	}
	// Copy before spawning: both packers may write to the EDNS record.
	fallbackMessage := message.Copy()
	primaryMessage := message.Copy()
	primaryCtx, cancelPrimary := context.WithCancel(ctx)
	defer cancelPrimary()
	primaryCh := make(chan queryResult, 1)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				primaryCh <- queryResult{err: E.New("dns primary query panic: ", rec)}
			}
		}()
		msg, err := primaryQuery(primaryCtx, primaryMessage)
		primaryCh <- queryResult{msg: msg, err: err}
	}()

	timer := time.NewTimer(threshold)
	defer timer.Stop()

	var primaryResult *queryResult
	select {
	case result := <-primaryCh:
		if result.err == nil {
			// 主查询在阈值内正常应答 → 与旧行为完全一致，不触发 fallback。
			return result.msg, false, nil
		}
		// 主查询提前失败 → 立即启动 fallback（不必空等到阈值）。
		primaryResult = &result
	case <-timer.C:
		// 主查询超时未返回 → 启动 fallback 竞速，主查询继续等待。
	case <-ctx.Done():
		// 调用方取消：主查询使用同一 ctx 会随之尽快返回，等待并原样返回其结果（保持旧语义）。
		result := <-primaryCh
		return result.msg, false, result.err
	}

	r.logger.DebugContext(ctx, "fast fallback triggered for ", FormatQuestion(message.Question[0].String()), " after ", threshold)
	fallbackCtx, cancelFallback := context.WithCancel(ctx)
	defer cancelFallback()
	fallbackCh := make(chan queryResult, 1)
	// 🔥 修复(数据竞争): fallback 与主查询并发运行，而各传输层在发包前都会做
	// `exMessage := *message` 浅拷贝后 PackBuffer —— Extra 里的 *dns.OPT 指针是共享的，
	// miekg/dns 打包时无条件 SetExtendedRcode 写 opt.Hdr.Ttl，构成写-写竞争。
	// 给 fallback 分支一份独立副本。

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				fallbackCh <- queryResult{err: E.New("dns fallback query panic: ", rec)}
			}
		}()
		msg, err := r.exchangeFallback(fallbackCtx, fallbackMessage, options)
		fallbackCh <- queryResult{msg: msg, err: err}
	}()

	// 主查询已失败时置 nil 禁用其 case（nil channel 永久阻塞）。
	waitPrimaryCh := primaryCh
	if primaryResult != nil {
		waitPrimaryCh = nil
	}
	for {
		select {
		case result := <-waitPrimaryCh:
			if result.err == nil {
				// 主查询后到但正常应答 → 仍优先按主查询结果返回（交由调用方做污染检测）。
				return result.msg, false, nil
			}
			primaryResult = &result
			waitPrimaryCh = nil
		case result := <-fallbackCh:
			if result.err == nil && result.msg != nil {
				// Id 已由 exchangeFallback 在出口统一还原（DoH/DoH3 应答 Id 恒为 0）。
				r.fallbackTriggered.Add(1)
				r.logger.DebugContext(ctx, "fast fallback answered for ", FormatQuestion(message.Question[0].String()))
				return result.msg, true, nil
			}
			fallbackCh = nil
		case <-ctx.Done():
			// 调用方取消：保持旧语义 —— 以主查询的结果/错误为准。
			if primaryResult != nil {
				return primaryResult.msg, false, primaryResult.err
			}
			result := <-waitPrimaryCh
			return result.msg, false, result.err
		}
		if waitPrimaryCh == nil && fallbackCh == nil {
			// 主备全败 → 返回主查询的错误（与未开启 Fast Fallback 一致）。
			return primaryResult.msg, false, primaryResult.err
		}
	}
}

// P-Box 魔改(P2): pboxExchange —— 把此前「写了但从不被调用」的 DNS 高级魔改真正接进主查询链路。
//
// ★no-regression 铁律★：所有增强路径都【按开关/条件门控】，任一开关未开或不满足条件即【逐字节等价官方】
//
//	`r.client.Exchange`。默认配置(concurrent=false、singleflight 关、无 fallbackFilter)下本函数就是原调用。
//
// 关键护栏（防破坏分流/地址限制/FakeIP）：
//   - responseCheck != nil（address-limit 重匹配查询）→ 一律走原始 client.Exchange，绝不 singleflight/竞速/fallback，
//     保持地址限制重匹配语义完全不变（#5 明确要求回归的高危点）。
//   - 并发竞速与同族回退只在同族服务器之间进行（dns-cn* 只与 dns-cn* 比），因此对规则命中的查询同样安全；
//     NXDOMAIN 不会抢先胜出，有 NOERROR 时优先采用。
//   - FakeIP transport → 不竞速、不回退。
//   - 竞速失败自动回退单 transport → 可用性绝不下降。
func (r *Router) pboxExchange(ctx context.Context, transport adapter.DNSTransport, message *mDNS.Msg, options adapter.DNSQueryOptions, responseCheck func(*mDNS.Msg) bool, rule adapter.DNSRule) (*mDNS.Msg, error) {
	// address-limit 重匹配查询：保持原语义，不启用任何增强。
	if responseCheck != nil {
		return r.client.Exchange(ctx, transport, message, options, responseCheck)
	}

	// Coalesce the full operation. A matched rule never shares an unruled
	// query's cross-family fallback result, even when both use the same transport.
	if !r.enableSingleflight || r.singleflight == nil {
		return r.exchangeWithPolicy(ctx, transport, message, options, rule)
	}
	key := GetQueryKey(message, transport, options)
	if key == "" {
		return r.exchangeWithPolicy(ctx, transport, message, options, rule)
	}
	if rule != nil {
		key = "matched:" + key
	} else {
		key = "default:" + key
	}
	msg, err, shared := r.singleflight.doExchange(ctx, key, func() (*mDNS.Msg, error) {
		// Each upstream attempt has its own timeout. Leave time for family retry
		// and filtered fallback even when the initiating caller disconnects.
		leader, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*r.queryTimeout())
		defer cancel()
		return r.exchangeWithPolicy(leader, transport, message, options, rule)
	})
	if shared {
		r.singleflightMerged.Add(1)
		if msg != nil {
			msg.Id = message.Id
		}
	}
	return msg, err
}

var errFilteredAnswer = errors.New("filtered DNS response")

func filteredResult(query, answer *mDNS.Msg, err error) (*mDNS.Msg, error) {
	if errors.Is(err, errFilteredAnswer) {
		return new(mDNS.Msg).SetRcode(query, mDNS.RcodeServerFailure), nil
	}
	return answer, err
}

func (r *Router) exchangeWithPolicy(ctx context.Context, transport adapter.DNSTransport, message *mDNS.Msg, options adapter.DNSQueryOptions, rule adapter.DNSRule) (*mDNS.Msg, error) {
	eligible := rule == nil && transport != nil && transport.Type() != C.DNSTypeFakeIP
	var targets []string
	if eligible && len(r.fallbackServerTags) > 0 {
		targets = r.fallbackTargets(transport)
		ctx = context.WithValue(ctx, reservedFallback{}, targets)
	}
	sameFamilyEligible := len(message.Question) > 0 && r.sameFamilyFallbackAvailable(transport)
	// Every family result must pass the same policy checks as a primary answer.
	primaryQuery := func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
		if sameFamilyEligible && r.transportUnhealthy(transport.Tag()) {
			if fb, ok := r.exchangeSameFamily(ctx, transport, message, options); ok {
				return fb, nil
			}
		}
		if r.concurrent && sameFamilyEligible {
			if raced, ok := r.exchangeFamilyRace(ctx, transport, message, options); ok {
				return raced, nil
			}
		}
		response, err := r.client.Exchange(ctx, transport, message, options, nil)
		if sameFamilyEligible {
			if ctx.Err() != nil {
				return response, err
			}
			r.markTransportHealth(transport.Tag(), err == nil)
			if err != nil {
				if fb, ok := r.exchangeSameFamily(ctx, transport, message, options); ok {
					return fb, nil
				}
			}
		}
		return response, err
	}

	if !eligible {
		return primaryQuery(ctx, message)
	}
	// Reject a polluted primary before it can win a fast race. One fallback attempt per query.
	validated := func(ctx context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
		response, err := primaryQuery(ctx, q)
		if err != nil {
			return nil, err
		}
		if response != nil && r.fallbackFilter != nil && r.fallbackFilter.IsPollutedWithGeoIP(response, r.geoIPApplicable(transport)) {
			return nil, errFilteredAnswer
		}
		return response, nil
	}
	if len(targets) == 0 {
		response, err := validated(ctx, message)
		return filteredResult(message, response, err)
	}
	r.configMu.RLock()
	threshold := r.fallbackThreshold
	r.configMu.RUnlock()
	if threshold > 0 {
		returnFast, _, err := r.exchangeWithFastFallback(ctx, message, options, validated, threshold)
		return filteredResult(message, returnFast, err)
	}
	response, err := validated(ctx, message)
	if err == nil || ctx.Err() != nil {
		return response, err
	}
	fb, fbErr := r.exchangeFallback(ctx, message, options)
	if fbErr != nil {
		if errors.Is(err, errFilteredAnswer) {
			return filteredResult(message, nil, err)
		}
		return nil, E.Cause(fbErr, "primary DNS failed: ", err)
	}
	r.fallbackTriggered.Add(1)
	return fb, nil
}

// P-Box 魔改: getConcurrentTransports 获取用于并发查询的 transports
func (r *Router) getConcurrentTransports() []adapter.DNSTransport {
	// P-Box 魔改: 防止空指针 panic
	if r.transport == nil {
		return nil
	}

	// 🔥 修复: FakeIP 必须【先过滤再判数量】。
	//   FakeIP 是本地合成应答，必然赢下竞速；一旦混进竞速池，所有查询都会拿到假 IP，
	//   直连分流全部失效。原实现把「总数 <= concurrentCount」的提前返回放在过滤【之前】，
	//   而 concurrentCount 默认为 3（router.go），典型配置 fakeip+local+remote 恰好 3 个，
	//   正好命中提前返回 → 过滤被整段跳过，pboxExchange 注释承诺的「已过滤 FakeIP」在此路径上不成立。
	var validTransports []adapter.DNSTransport
	for _, t := range r.transport.Transports() {
		if t.Type() != C.DNSTypeFakeIP {
			validTransports = append(validTransports, t)
		}
	}

	if len(validTransports) <= r.concurrentCount {
		return validTransports
	}

	return validTransports[:r.concurrentCount]
}

// P-Box 魔改: IsConcurrentEnabled 检查是否启用并发
func (r *Router) IsConcurrentEnabled() bool {
	return r.concurrent
}

// P-Box 魔改: IsFallbackEnabled 检查是否启用 Fallback
func (r *Router) IsFallbackEnabled() bool {
	return r.fallbackFilter != nil && len(r.fallbackServerTags) > 0
}

// P-Box 魔改: GetEnhancedStats 获取增强统计信息
func (r *Router) GetEnhancedStats() map[string]int64 {
	total, success, cached := r.GetDNSStats()
	return map[string]int64{
		"total": total, "success": success, "cached": cached,
		"fakeip":              r.fakeIPQueries.Load(),
		"lazy_hit":            r.lazyHitQueries.Load(),
		"singleflight_merged": r.singleflightMerged.Load(),
		"fallback_triggered":  r.fallbackTriggered.Load(),
	}
}

// P-Box 魔改: SetFallbackThreshold 设置 Fast Fallback 超时阈值
func (r *Router) SetFallbackThreshold(threshold time.Duration) {
	r.configMu.Lock()
	defer r.configMu.Unlock()
	r.fallbackThreshold = threshold
}

// SetDualStackMode 设置双栈选择模式。
//
// ⚠️ 未接入查询链路：r.dualStackMode / r.dualSelector 这两个字段除了构造与本函数外，
// 全代码库【没有任何读取点】——双栈选择逻辑尚未实现。本函数当前只改内存状态，不改变任何 DNS 行为。
// 接线前请勿把它暴露给 API，否则会得到一个「调用成功、日志正常、行为纹丝不动」的开关。
func (r *Router) SetDualStackMode(mode DualStackMode) {
	r.configMu.Lock()
	r.dualStackMode = mode
	if r.dualSelector != nil {
		r.dualSelector = NewDualSelector(DualSelectorConfig{
			Mode: mode,
		})
	}
	r.configMu.Unlock()
	r.logger.Warn("SetDualStackMode called but dual-stack selection is not wired into the query path; this call has no effect on DNS behavior")
}

// SetLazyCacheEnabled 设置 Lazy Cache 开关。
//
// ⚠️ 未接入查询链路：真正的 lazy cache 状态在 Client 上（client.lazyCacheEnabled / client.lazyStore），
// 在 NewClient 时按 options.LazyCacheEnabled 一次性确定，之后无写入口；Router 侧的
// r.enableLazyCache / r.lazyCache 没有任何查询路径会读。
//
// 未直接打通的原因：client.lazyCacheEnabled 在查询热路径（client.go 的 loadLazy / storeLazy）
// 上被无锁读取，运行时翻转需要给热路径加同步（atomic 化）并把 lazyStore 改为恒定分配，
// 属于独立改动；在此之前先如实告警，避免调用方误以为已生效。
func (r *Router) SetLazyCacheEnabled(enabled bool, ttl int) {
	r.configMu.Lock()
	r.enableLazyCache = enabled
	r.lazyCacheTTL = ttl
	if r.lazyCache != nil {
		r.lazyCache = NewLazyCacheManager(LazyCacheConfig{
			Enabled: enabled,
			LazyTTL: ttl,
		})
	}
	r.configMu.Unlock()
	r.logger.Warn("SetLazyCacheEnabled called but lazy cache state lives on the DNS client and is fixed at construction; this call has no effect on DNS behavior")
}

// P-Box 魔改: fillDNSQueryInfo 填充 DNS 查询信息（用于 API 返回）。
//
// 🔥 P-Box 修复(死代码): 本函数此前全代码库零调用，导致 /dns/query 响应里的
// Outbound / MatchedRule / DNSServer / Cached 四个字段永远不出现 —— 面板上的
// 「命中规则 / 出站 / 是否缓存」是个从未生效的假功能。现由 Router.Exchange 在
// 查询结束后调用。cached 由 countExchange 在确认最终应答后设置。
func (r *Router) fillDNSQueryInfo(ctx context.Context, transport adapter.DNSTransport, rule adapter.DNSRule, ruleIndex int) {
	info := adapter.DNSQueryInfoFromContext(ctx)
	if info == nil {
		// 不是来自 API 的查询（普通 DNS 流量），无需填充。
		return
	}
	cached := info.Cached
	// 确定出站类型
	outboundType := "proxy"
	outboundName := ""
	if transport == nil {
		outboundType = "reject"
	} else {
		outboundName = transport.Tag()
		switch transport.Type() {
		case C.DNSTypeFakeIP:
			outboundType = "fakeip"
		case C.DNSTypeLocal:
			outboundType = "direct"
		default:
			// 检查 transport 的标签是否表示直连
			tag := transport.Tag()
			if tag == "local" || tag == "direct" || tag == "local-dns" || tag == "alidns" || tag == "dnspod" {
				outboundType = "direct"
			}
		}
	}

	// 获取规则描述
	ruleDesc := ""
	if rule != nil {
		ruleDesc = rule.String()
	}

	// 获取传输信息
	transportTag := ""
	transportType := ""
	if transport != nil {
		transportTag = transport.Tag()
		transportType = transport.Type()
	}

	// 调用 adapter 的设置函数
	adapter.SetDNSQueryInfo(ctx, outboundType, outboundName, ruleDesc, ruleIndex, transportTag, transportType, cached)
}
