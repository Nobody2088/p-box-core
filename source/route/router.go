package route

import (
	"context"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing-box/common/stats"
	"github.com/sagernet/sing-box/common/taskmonitor"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/task"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	"github.com/sagernet/sing/service/pause"
)

var _ adapter.Router = (*Router)(nil)

type Router struct {
	ctx                          context.Context
	logger                       log.ContextLogger
	inbound                      adapter.InboundManager
	outbound                     adapter.OutboundManager
	dns                          adapter.DNSRouter
	dnsTransport                 adapter.DNSTransportManager
	connection                   adapter.ConnectionManager
	network                      adapter.NetworkManager
	httpClientManager            adapter.HTTPClientManager
	rules                        []adapter.Rule
	needFindProcess              bool
	ruleSetNeedFindProcess       atomic.Bool
	ruleSetNeedFindProcessAccess sync.Mutex
	hasUpdatableRuleSet          bool
	needFindNeighbor             bool
	leaseFiles                   []string
	ruleSets                     []adapter.RuleSet
	ruleSetMap                   map[string]adapter.RuleSet
	ruleSetUpdater               *R.RuleSetUpdater
	processSearcher              process.Searcher
	processCache                 *freelru.Cache[processCacheKey, processCacheEntry]
	neighborResolver             adapter.NeighborResolver
	pauseManager                 pause.Manager
	trackers                     []adapter.ConnectionTracker
	platformInterface            adapter.PlatformInterface
	started                      bool

	// 🔥 P-Box 魔改: 动态路由规则/规则集（零中断热载）
	// rules 切片采用 copy-on-write：写路径持 ruleAccess 重建切片后原子替换快照，
	// matchRule 热路径只做一次原子 Load，无锁开销。
	ruleAccess      sync.Mutex
	rulesCache      atomic.Pointer[[]adapter.Rule]
	ruleIDIndex     map[string][]adapter.Rule // _pbox_id → 规则组（静态+动态共用一套 id）
	ruleIDRuleSets  map[string][]string       // _pbox_id → 引用的 rule_set tag（注销 rule_set 前检查）
	ruleSetAccess   sync.RWMutex              // 保护 ruleSets / ruleSetMap / dynamicRuleSets / pendingRuleSets
	dynamicRuleSets map[string]bool           // 动态注册的 rule_set tag（只允许注销这些）
	// pendingRuleSets 记录「正在注册、尚未发布」的 tag。CreateRuleSet 的启动阶段
	// （remote 类型可能同步下载数十秒）不持锁也不对外可见，靠它给并发的同 tag 请求去重。
	pendingRuleSets map[string]bool
}

func NewRouter(ctx context.Context, logFactory log.Factory, options option.RouteOptions, dnsOptions option.DNSOptions) *Router {
	platformInterface := service.FromContext[adapter.PlatformInterface](ctx)
	return &Router{
		ctx:               ctx,
		logger:            logFactory.NewLogger("router"),
		inbound:           service.FromContext[adapter.InboundManager](ctx),
		outbound:          service.FromContext[adapter.OutboundManager](ctx),
		dns:               service.FromContext[adapter.DNSRouter](ctx),
		dnsTransport:      service.FromContext[adapter.DNSTransportManager](ctx),
		connection:        service.FromContext[adapter.ConnectionManager](ctx),
		network:           service.FromContext[adapter.NetworkManager](ctx),
		httpClientManager: service.FromContext[adapter.HTTPClientManager](ctx),
		rules:             make([]adapter.Rule, 0, len(options.Rules)),
		ruleSetMap:        make(map[string]adapter.RuleSet),
		needFindProcess:   hasRule(options.Rules, isProcessRule) || hasDNSRule(dnsOptions.Rules, isProcessDNSRule) || options.FindProcess || C.IsAndroid && platformInterface != nil,
		needFindNeighbor:  hasRule(options.Rules, isNeighborRule) || hasDNSRule(dnsOptions.Rules, isNeighborDNSRule) || hasLocalNeighborDNSServer(dnsOptions.Servers) || options.FindNeighbor,
		leaseFiles:        options.DHCPLeaseFiles,
		pauseManager:      service.FromContext[pause.Manager](ctx),
		platformInterface: platformInterface,
		// 🔥 P-Box 魔改: 动态规则/规则集索引
		ruleIDIndex:     make(map[string][]adapter.Rule),
		ruleIDRuleSets:  make(map[string][]string),
		dynamicRuleSets: make(map[string]bool),
		pendingRuleSets: make(map[string]bool),
	}
}

func (r *Router) Initialize(rules []option.Rule, ruleSets []option.RuleSet) error {
	for i, options := range rules {
		err := R.ValidateNoNestedRuleActions(options)
		if err != nil {
			return E.Cause(err, "parse rule[", i, "]")
		}
		rule, err := R.NewRule(r.ctx, r.logger, options, true)
		if err != nil {
			return E.Cause(err, "parse rule[", i, "]")
		}
		r.rules = append(r.rules, rule)
		// 🔥 P-Box 魔改: 登记带 _pbox_id 的静态规则，供动态 API 按 id 替换/删除
		if options.PBoxID != "" {
			r.ruleIDIndex[options.PBoxID] = append(r.ruleIDIndex[options.PBoxID], rule)
			r.ruleIDRuleSets[options.PBoxID] = append(r.ruleIDRuleSets[options.PBoxID], ruleSetTagsFromRule(options)...)
		}
	}
	for i, options := range ruleSets {
		for _, tag := range options.Tag {
			if _, exists := r.ruleSetMap[tag]; exists {
				return E.New("duplicate rule-set tag: ", tag)
			}
			ruleSet, err := R.NewRuleSet(r.ctx, r.logger, tag, options)
			if err != nil {
				return E.Cause(err, "parse rule-set[", i, "]")
			}
			r.ruleSets = append(r.ruleSets, ruleSet)
			r.ruleSetMap[tag] = ruleSet
			if options.Type != C.RuleSetTypeInline {
				r.hasUpdatableRuleSet = true
			}
		}
	}
	// 🔥 P-Box 魔改: 建立规则快照，matchRule 热路径从快照原子读取
	r.syncRulesCacheLocked()
	return nil
}

func (r *Router) ValidateRuleActions() error {
	for i, rule := range r.rules {
		var outboundTag, serverTag string
		switch action := rule.Action().(type) {
		case *R.RuleActionRoute:
			outboundTag = action.Outbound
		case *R.RuleActionBypass:
			outboundTag = action.Outbound
		case *R.RuleActionResolve:
			serverTag = action.Server
		}
		if outboundTag != "" {
			if _, loaded := r.outbound.Outbound(outboundTag); !loaded {
				return E.New("rule[", i, "]: outbound not found: ", outboundTag)
			}
		}
		if serverTag != "" {
			if _, loaded := r.dnsTransport.Transport(serverTag); !loaded {
				return E.New("rule[", i, "]: DNS server not found: ", serverTag)
			}
		}
	}
	return nil
}

func (r *Router) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	monitor := taskmonitor.New(r.logger, C.StartTimeout)
	switch stage {
	case adapter.StartStateInitialize:
		// Close the live snapshot so removed entries are not closed twice.
		scope.Add(func() error {
			var errs []error
			for _, rs := range r.ruleSetsSnapshot() {
				errs = append(errs, rs.Close())
			}
			return E.Errors(errs...)
		})
		if r.needFindNeighbor {
			if r.platformInterface != nil && r.platformInterface.UsePlatformNeighborResolver() {
				monitor.Start("initialize neighbor resolver")
				resolver := newPlatformNeighborResolver(r.logger, r.platformInterface)
				err := resolver.Start()
				monitor.Finish()
				if err != nil {
					r.logger.Error(E.Cause(err, "start neighbor resolver"))
				} else {
					r.neighborResolver = resolver
					scope.Add(resolver.Close)
				}
			} else {
				monitor.Start("initialize neighbor resolver")
				resolver, err := newNeighborResolver(r.logger, r.leaseFiles)
				monitor.Finish()
				if err != nil {
					if err != os.ErrInvalid {
						r.logger.Error(E.Cause(err, "create neighbor resolver"))
					}
				} else {
					err = resolver.Start()
					if err != nil {
						r.logger.Error(E.Cause(err, "start neighbor resolver"))
					} else {
						r.neighborResolver = resolver
						scope.Add(resolver.Close)
					}
				}
			}
		}
	case adapter.StartStateStart:
		// 🔥 P-Box 魔改: 初始化规则统计模块
		dataDir := filemanager.BasePath(r.ctx, "")
		stats.Initialize(dataDir)
		scope.Add(func() error { stats.Close(); return nil })

		var startContext *adapter.HTTPStartContext
		if len(r.ruleSets) > 0 {
			monitor.Start("initialize rule-set")
			startContext = adapter.NewHTTPStartContext()
			var ruleSetStartGroup task.Group
			for i, ruleSet := range r.ruleSets {
				ruleSetInPlace := ruleSet
				ruleSetStartGroup.Append0(func(ctx context.Context) error {
					err := ruleSetInPlace.StartContext(ctx, startContext)
					if err != nil {
						return E.Cause(err, "initialize rule-set[", i, "]")
					}
					return nil
				})
			}
			ruleSetStartGroup.Concurrency(5)
			ruleSetStartGroup.FastFail()
			err := ruleSetStartGroup.Run(r.ctx)
			monitor.Finish()
			if err != nil {
				return err
			}
		}
		if startContext != nil {
			startContext.Close()
		}
		r.ruleSetUpdater = R.NewRuleSetUpdater(r.ctx, r.logger, r.ruleSets)
		if r.ruleSetUpdater != nil {
			scope.Add(r.ruleSetUpdater.Close)
		}
		r.network.Initialize(r.ruleSets)
		for _, ruleSet := range r.ruleSets {
			ruleSet.RegisterCallback(func(adapter.RuleSet) {
				r.updateRuleSetNeedFindProcess()
			})
		}
		r.updateRuleSetNeedFindProcess()
		if r.NeedFindProcess() || r.hasUpdatableRuleSet {
			if r.platformInterface != nil && r.platformInterface.UsePlatformConnectionOwnerFinder() {
				r.processSearcher = newPlatformSearcher(r.platformInterface)
			} else {
				monitor.Start("initialize process searcher")
				searcher, err := process.NewSearcher(process.Config{
					Logger:         r.logger,
					PackageManager: r.network.PackageManager(),
				})
				monitor.Finish()
				if err != nil {
					if err != os.ErrInvalid {
						r.logger.Warn(E.Cause(err, "create process searcher"))
					}
				} else {
					r.processSearcher = searcher
				}
			}
		}
		if r.processSearcher != nil {
			scope.Add(r.processSearcher.Close)
			processCache := common.Must1(freelru.New[processCacheKey, processCacheEntry](256, maphash.NewHasher[processCacheKey]().Hash32, true))
			processCache.SetLifetime(200 * time.Millisecond)
			r.processCache = processCache
		}
		scope.Add(func() error {
			var errs []error
			for _, rule := range r.Rules() {
				errs = append(errs, rule.Close())
			}
			return E.Errors(errs...)
		})
		r.ruleAccess.Lock()
		for i, rule := range r.rules {

			monitor.Start("initialize rule[", i, "]")
			err := rule.Start()
			monitor.Finish()
			if err != nil {
				r.ruleAccess.Unlock()
				return E.Cause(err, "initialize rule[", i, "]")
			}
		}
		r.started = true
		r.ruleAccess.Unlock()
	case adapter.StartStatePostStart:
		if r.ruleSetUpdater != nil {
			r.ruleSetUpdater.Start()
		}
		return nil
	case adapter.StartStateStarted:
		// 🔥 P-Box 魔改: 持锁快照遍历；动态注册的 rule_set 由 Router 自持引用
		// (refs>=1)，Cleanup 不会清空其规则
		for _, ruleSet := range r.ruleSetsSnapshot() {
			ruleSet.Cleanup()
		}
		runtime.GC()
	}
	return nil
}

func (r *Router) RuleSet(tag string) (adapter.RuleSet, bool) {
	// 🔥 P-Box 魔改: 动态注册 rule_set 后 map 存在并发读写，必须加读锁
	// （Go map 并发读写是不可恢复的 fatal error）
	r.ruleSetAccess.RLock()
	ruleSet, loaded := r.ruleSetMap[tag]
	r.ruleSetAccess.RUnlock()
	return ruleSet, loaded
}

func (r *Router) Rules() []adapter.Rule {
	// 🔥 P-Box 魔改: 返回 copy-on-write 快照，与动态写路径无竞态
	if cached := r.rulesCache.Load(); cached != nil {
		return *cached
	}
	return r.rules
}

func (r *Router) AppendTracker(tracker adapter.ConnectionTracker) {
	r.trackers = append(r.trackers, tracker)
}

func (r *Router) NeedFindProcess() bool {
	return r.needFindProcess || r.ruleSetNeedFindProcess.Load()
}

func (r *Router) updateRuleSetNeedFindProcess() {
	r.ruleSetNeedFindProcessAccess.Lock()
	defer r.ruleSetNeedFindProcessAccess.Unlock()
	r.ruleSetNeedFindProcess.Store(slices.ContainsFunc(r.ruleSets, func(ruleSet adapter.RuleSet) bool {
		return ruleSet.Metadata().ContainsProcessRule
	}))
}

func (r *Router) NeedFindNeighbor() bool {
	return r.needFindNeighbor
}

func (r *Router) NeighborResolver() adapter.NeighborResolver {
	return r.neighborResolver
}

func (r *Router) ResetNetwork() {
	r.httpClientManager.ResetNetwork()
	r.dns.ResetNetwork()
	if r.processCache != nil {
		r.processCache.Purge()
	}
	if r.processSearcher != nil {
		r.processSearcher.ResetCache()
	}
}
