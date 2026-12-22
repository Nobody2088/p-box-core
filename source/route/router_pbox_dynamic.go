package route

// 🔥 P-Box 魔改: 运行时动态路由规则 / 规则集管理（零中断热载）
//
// 设计:
//   - rules 切片 copy-on-write: 写路径持 ruleAccess 重建切片后原子替换快照，
//     matchRule 热路径仅一次 atomic.Load，零锁开销。
//   - 规则以 _pbox_id 分组管理，配置文件生成的静态规则（带 _pbox_id）与
//     动态创建的规则共用同一套 id 体系，支持按 id 原位替换/删除。
//   - rule_set 动态注册: 只跑 StartContext + PostStart，显式不跑
//     StartStateStarted（Cleanup 会在 refs==0 时清空已解析规则）。
//     注册成功后 Router 自持一个引用（IncRef），保证 remote 类型的周期
//     更新协程永远不会因 refs==0 清空规则。
//   - 锁顺序: ruleAccess → ruleSetAccess（CreateRules 持 ruleAccess 时
//     rule.Start() 内部会 RLock ruleSetAccess；RemoveRuleSet 按相同顺序取锁）。

import (
	"context"
	"path/filepath"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"
)

// 动态规则插入位置
const (
	RulePositionAfterDNS = "after_dns" // 默认: 头部连续 hijack-dns 规则之后
	RulePositionHead     = "head"
	RulePositionTail     = "tail"
)

// ruleSetRegisterTimeout 动态注册 rule_set 的超时（remote 类型 StartContext 会同步下载）
const ruleSetRegisterTimeout = 60 * time.Second

// ruleCloseGracePeriod 被替换/移除规则的延迟关闭窗口。
const ruleCloseGracePeriod = 30 * time.Second

// closeRulesDeferred 延迟关闭被替换/移除的规则。
// 🔥 P-Box 修复(并发安全): matchRule 热路径从 rulesCache 原子读取快照后无锁逐条
// Match，规则刚从快照移除时可能仍有在途匹配持有旧快照。立即 Close 会使规则内
// rule_set 引用计数减到 0 并触发内容清空，在途匹配读到空规则集 → 错误路由。
// 单次匹配耗时微秒级，30s 宽限期远超任何在途匹配的生命周期；进程退出路径无需
// 等待该 timer（规则随进程销毁）。
func closeRulesDeferred(rules []adapter.Rule) {
	if len(rules) == 0 {
		return
	}
	time.AfterFunc(ruleCloseGracePeriod, func() {
		for _, rule := range rules {
			_ = rule.Close()
		}
	})
}

// syncRulesCacheLocked 重建规则快照。调用方必须持有 ruleAccess（启动期单线程除外）。
func (r *Router) syncRulesCacheLocked() {
	snapshot := make([]adapter.Rule, len(r.rules))
	copy(snapshot, r.rules)
	r.rulesCache.Store(&snapshot)
}

// ruleSetsSnapshot 返回 ruleSets 切片的持锁拷贝，供启动/关闭阶段遍历。
func (r *Router) ruleSetsSnapshot() []adapter.RuleSet {
	r.ruleSetAccess.RLock()
	defer r.ruleSetAccess.RUnlock()
	snapshot := make([]adapter.RuleSet, len(r.ruleSets))
	copy(snapshot, r.ruleSets)
	return snapshot
}

// ruleSetTagsFromRule 提取一条规则引用的全部 rule_set tag（递归 logical 子规则）。
func ruleSetTagsFromRule(options option.Rule) []string {
	var tags []string
	switch options.Type {
	case "", C.RuleTypeDefault:
		tags = append(tags, options.DefaultOptions.RuleSet...)
	case C.RuleTypeLogical:
		for _, sub := range options.LogicalOptions.Rules {
			tags = append(tags, ruleSetTagsFromRule(sub)...)
		}
	}
	return tags
}

func ruleSetTagsFromRules(options []option.Rule) []string {
	var tags []string
	for _, ruleOptions := range options {
		tags = append(tags, ruleSetTagsFromRule(ruleOptions)...)
	}
	return tags
}

// ruleInsertIndexLocked 计算插入下标。after_dns 语义为「头部连续的前置基础设施
// 规则（sniff / hijack-dns / resolve / route-options）之后」，保证动态规则既不会抢在
// DNS 劫持之前吞掉 53 端口流量，也不会插到 sniff 之前拿不到嗅探出的域名。
// 🔥 P-Box 修复: 原实现只跳过 hijack-dns，1.11+ 标准配置首条是 {"action":"sniff"}，
// 会算出 index=0，动态规则被插到 sniff/hijack-dns 之前：域名类规则因无嗅探域名静默
// 失效，且 53 端口流量被动态规则抢走、DNS 劫持失灵。
func (r *Router) ruleInsertIndexLocked(position string) int {
	switch position {
	case RulePositionHead:
		return 0
	case RulePositionTail:
		return len(r.rules)
	default: // after_dns
		index := 0
		for _, rule := range r.rules {
			if !isPrefaceRule(rule) {
				break
			}
			index++
		}
		return index
	}
}

// isPrefaceRule 判断是否为头部"前置基础设施规则"：不产生终态路由决策、
// 必须保持在所有业务规则之前的 action（嗅探 / DNS 劫持 / 域名解析 / 连接选项）。
func isPrefaceRule(rule adapter.Rule) bool {
	if rule.Action() == nil {
		return false
	}
	switch rule.Action().Type() {
	case C.RuleActionTypeSniff, C.RuleActionTypeHijackDNS,
		C.RuleActionTypeResolve, C.RuleActionTypeRouteOptions:
		return true
	default:
		return false
	}
}

// buildRulesLocked 构造并（核心已启动时）启动一组规则；任一失败则整组回滚。
func (r *Router) buildRulesLocked(id string, options []option.Rule) ([]adapter.Rule, error) {
	newRules := make([]adapter.Rule, 0, len(options))
	for i, ruleOptions := range options {
		rule, err := R.NewRule(r.ctx, r.logger, ruleOptions, false)
		if err != nil {
			for _, built := range newRules {
				_ = built.Close()
			}
			return nil, E.Cause(err, "parse rule[", i, "] for ", id)
		}
		newRules = append(newRules, rule)
	}
	if r.started {
		for i, rule := range newRules {
			if err := rule.Start(); err != nil {
				for j := 0; j <= i; j++ {
					_ = newRules[j].Close()
				}
				return nil, E.Cause(err, "start rule[", i, "] for ", id)
			}
		}
	}
	return newRules, nil
}

// CreateRules 动态创建一组规则并按 position 原子插入。id 已存在时报错（应使用 ReplaceRules）。
func (r *Router) CreateRules(id string, options []option.Rule, position string) error {
	if id == "" {
		return E.New("missing rule id")
	}
	if len(options) == 0 {
		return E.New("empty rules for id: ", id)
	}
	r.ruleAccess.Lock()
	defer r.ruleAccess.Unlock()
	if _, exists := r.ruleIDIndex[id]; exists {
		return E.New("rules already exist for id: ", id)
	}
	newRules, err := r.buildRulesLocked(id, options)
	if err != nil {
		return err
	}
	index := r.ruleInsertIndexLocked(position)
	updated := make([]adapter.Rule, 0, len(r.rules)+len(newRules))
	updated = append(updated, r.rules[:index]...)
	updated = append(updated, newRules...)
	updated = append(updated, r.rules[index:]...)
	r.rules = updated
	r.ruleIDIndex[id] = newRules
	r.ruleIDRuleSets[id] = ruleSetTagsFromRules(options)
	r.syncRulesCacheLocked()
	r.logger.Info("pbox: created ", len(newRules), " dynamic rule(s) for id [", id, "] at index ", index)
	return nil
}

// ReplaceRules 原子替换 id 下的全部规则，新规则组落在原第一条旧规则的位置。
// id 不存在时等价于 CreateRules(after_dns)；options 为空时等价于删除（幂等）。
func (r *Router) ReplaceRules(id string, options []option.Rule) error {
	if id == "" {
		return E.New("missing rule id")
	}
	r.ruleAccess.Lock()
	oldRules, exists := r.ruleIDIndex[id]
	if !exists {
		r.ruleAccess.Unlock()
		if len(options) == 0 {
			return nil
		}
		return r.CreateRules(id, options, RulePositionAfterDNS)
	}

	var newRules []adapter.Rule
	if len(options) > 0 {
		var err error
		newRules, err = r.buildRulesLocked(id, options)
		if err != nil {
			r.ruleAccess.Unlock()
			return err
		}
	}

	oldSet := make(map[adapter.Rule]bool, len(oldRules))
	for _, rule := range oldRules {
		oldSet[rule] = true
	}
	updated := make([]adapter.Rule, 0, len(r.rules)-len(oldRules)+len(newRules))
	inserted := false
	for _, rule := range r.rules {
		if oldSet[rule] {
			if !inserted {
				updated = append(updated, newRules...)
				inserted = true
			}
			continue
		}
		updated = append(updated, rule)
	}
	if !inserted {
		updated = append(updated, newRules...)
	}
	r.rules = updated
	if len(newRules) > 0 {
		r.ruleIDIndex[id] = newRules
		r.ruleIDRuleSets[id] = ruleSetTagsFromRules(options)
	} else {
		delete(r.ruleIDIndex, id)
		delete(r.ruleIDRuleSets, id)
	}
	r.syncRulesCacheLocked()
	r.ruleAccess.Unlock()

	closeRulesDeferred(oldRules)
	r.logger.Info("pbox: replaced rules for id [", id, "]: ", len(oldRules), " -> ", len(newRules))
	return nil
}

// RemoveRules 删除 id 下的全部规则。
func (r *Router) RemoveRules(id string) error {
	if id == "" {
		return E.New("missing rule id")
	}
	r.ruleAccess.Lock()
	oldRules, exists := r.ruleIDIndex[id]
	if !exists {
		r.ruleAccess.Unlock()
		return E.New("rules not found for id: ", id)
	}
	oldSet := make(map[adapter.Rule]bool, len(oldRules))
	for _, rule := range oldRules {
		oldSet[rule] = true
	}
	updated := make([]adapter.Rule, 0, len(r.rules))
	for _, rule := range r.rules {
		if oldSet[rule] {
			continue
		}
		updated = append(updated, rule)
	}
	r.rules = updated
	delete(r.ruleIDIndex, id)
	delete(r.ruleIDRuleSets, id)
	r.syncRulesCacheLocked()
	r.ruleAccess.Unlock()

	closeRulesDeferred(oldRules)
	r.logger.Info("pbox: removed ", len(oldRules), " dynamic rule(s) for id [", id, "]")
	return nil
}

// DynamicRuleIDs 返回已登记的规则 id 与各自的规则条数（含配置文件带 _pbox_id 的静态规则）。
func (r *Router) DynamicRuleIDs() map[string]int {
	r.ruleAccess.Lock()
	defer r.ruleAccess.Unlock()
	result := make(map[string]int, len(r.ruleIDIndex))
	for id, rules := range r.ruleIDIndex {
		result[id] = len(rules)
	}
	return result
}

// validateLocalRuleSetPath 校验动态注册的 type:local 规则集路径落在 filemanager BasePath 内。
// 🔥 P-Box: path 直接来自 HTTP 请求体，不校验就是"让核心读取宿主机任意文件"。
func (r *Router) validateLocalRuleSetPath(options option.RuleSet) error {
	if options.Type != C.RuleSetTypeLocal {
		return nil
	}
	rawPath := options.LocalOptions.Path
	if rawPath == "" {
		return E.New("missing rule-set path: ", strings.Join(options.Tag, ","))
	}
	basePath := filemanager.BasePath(r.ctx, "")
	if basePath == "" {
		// 没有受管目录（如 CLI 直接运行）时，不接受动态注册本地规则集：
		// 此时无从界定信任边界，宁可 fail-closed。
		return E.New("dynamic local rule-set is not allowed without a managed base path: ", strings.Join(options.Tag, ","))
	}
	resolvedBase, err := filepath.Abs(basePath)
	if err != nil {
		return E.Cause(err, "resolve base path")
	}
	target := rawPath
	if !filepath.IsAbs(target) {
		target = filepath.Join(resolvedBase, target)
	}
	target = filepath.Clean(target)
	relative, err := filepath.Rel(resolvedBase, target)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return E.New("rule-set path escapes the managed directory: ", rawPath)
	}
	return nil
}

// CreateRuleSet 动态注册一个 rule_set。
// 生命周期只跑 StartContext + PostStart，不跑 StartStateStarted（其 Cleanup 会在
// refs==0 时清空已解析规则，inline 类型清空后不可恢复）。注册成功后 Router 自持
// 一个引用（IncRef），彻底规避 remote 周期更新在 refs==0 时清空规则的行为。
func (r *Router) CreateRuleSet(options option.RuleSet) error {
	// 1.14 起 rule_set.tag 支持多标签；动态注册 API 以单标签为身份，多标签请分多次注册。
	if len(options.Tag) != 1 || options.Tag[0] == "" {
		return E.New("dynamic rule-set requires exactly one tag")
	}
	tag := options.Tag[0]
	// 🔥 P-Box 修复: type:local 的 path 来自 HTTP 请求体，不加限制等于让调用方
	// 指定核心去读取（并持续监听）宿主机上的任意文件。限定在 filemanager 的
	// BasePath 目录树内，与配置文件、缓存文件同一信任域。
	if err := r.validateLocalRuleSetPath(options); err != nil {
		return err
	}
	// 🔥 P-Box 修复(发布过早的可见性窗口): 原实现先把 ruleSet 放进 ruleSetMap / ruleSets /
	// dynamicRuleSets，之后才 StartContext（remote 类型可能同步下载数十秒）和 IncRef。
	// 这个窗口里它已经对外可见，会出三类问题：
	//   1. 并发的 POST /rules 引用该 tag 时能查到它，但 s.rules 还是空的 —— 该规则
	//      在整个下载期间静默不命中；若下载最终失败，回滚会直接 Close 这个规则集，
	//      而引用它的规则仍持有已关闭对象，永久失效且无任何日志；
	//   2. 并发的 DELETE /rulesets/{tag} 看到 dynamicRuleSets[tag]==true 就允许注销，
	//      而此时 Router 的 IncRef 尚未执行，DecRef 会把 refs 打到 -1 直接 panic；
	//   3. GET /rulesets 会把一个尚未就绪的规则集报告为已注册。
	// 现在改为「完全就绪后再一次性发布」，启动阶段用 pendingRuleSets 去重同 tag 并发请求。
	r.ruleSetAccess.Lock()
	if _, exists := r.ruleSetMap[tag]; exists {
		r.ruleSetAccess.Unlock()
		return E.New("rule-set already exists: ", tag)
	}
	if r.pendingRuleSets[tag] {
		r.ruleSetAccess.Unlock()
		return E.New("rule-set registration already in progress: ", tag)
	}
	r.pendingRuleSets[tag] = true
	r.ruleSetAccess.Unlock()

	releasePending := func() {
		r.ruleSetAccess.Lock()
		delete(r.pendingRuleSets, tag)
		r.ruleSetAccess.Unlock()
	}

	ruleSet, err := R.NewRuleSet(r.ctx, r.logger, tag, options)
	if err != nil {
		releasePending()
		return E.Cause(err, "parse rule-set ", tag)
	}

	// remote 类型 StartContext 可能同步下载，加超时防止调用方挂死
	timeoutCtx, cancel := context.WithTimeout(r.ctx, ruleSetRegisterTimeout)
	httpContext := adapter.NewHTTPStartContext()
	err = ruleSet.StartContext(timeoutCtx, httpContext)
	httpContext.Close()
	cancel()
	if err != nil {
		releasePending()
		_ = ruleSet.Close()
		return E.Cause(err, "start rule-set ", tag)
	}

	// Router 自持一个引用，规则集在 refs>=1 期间不会被 Cleanup 清空。
	// 注：1.14 起 remote 规则集的周期更新由启动时构建的 RuleSetUpdater 负责，
	// 动态注册的 remote 规则集不参与周期更新（重启后由配置侧接管）。
	ruleSet.IncRef()

	// 就绪，一次性发布。
	r.ruleSetAccess.Lock()
	delete(r.pendingRuleSets, tag)
	if _, exists := r.ruleSetMap[tag]; exists {
		// 极端情况：启动期间配置重载等路径注册了同名规则集，放弃本次结果。
		r.ruleSetAccess.Unlock()
		ruleSet.DecRef()
		_ = ruleSet.Close()
		return E.New("rule-set already exists: ", tag)
	}
	r.ruleSetMap[tag] = ruleSet
	r.ruleSets = append(r.ruleSets, ruleSet)
	r.dynamicRuleSets[tag] = true
	r.ruleSetAccess.Unlock()

	r.logger.Info("pbox: registered dynamic rule-set [", tag, "] type=", options.Type)
	return nil
}

// RemoveRuleSet 注销动态注册的 rule_set。仍被任何已登记规则引用、或属于配置
// 文件静态注册时拒绝删除（直接 Close 会让引用它的规则静默退化为永不匹配）。
// 锁顺序与 CreateRules 一致：ruleAccess → ruleSetAccess。
func (r *Router) RemoveRuleSet(tag string) error {
	if tag == "" {
		return E.New("missing rule-set tag")
	}
	r.ruleAccess.Lock()
	defer r.ruleAccess.Unlock()
	for id, tags := range r.ruleIDRuleSets {
		for _, t := range tags {
			if t == tag {
				return E.New("rule-set [", tag, "] still referenced by rules id [", id, "]")
			}
		}
	}

	r.ruleSetAccess.Lock()
	ruleSet, exists := r.ruleSetMap[tag]
	if !exists {
		r.ruleSetAccess.Unlock()
		return E.New("rule-set not found: ", tag)
	}
	if !r.dynamicRuleSets[tag] {
		r.ruleSetAccess.Unlock()
		return E.New("rule-set [", tag, "] is static (from config), cannot remove")
	}
	delete(r.ruleSetMap, tag)
	delete(r.dynamicRuleSets, tag)
	r.ruleSets = common.Filter(r.ruleSets, func(it adapter.RuleSet) bool { return it != ruleSet })
	r.ruleSetAccess.Unlock()

	ruleSet.DecRef() // 撤销注册时的自持引用
	_ = ruleSet.Close()
	r.logger.Info("pbox: removed dynamic rule-set [", tag, "]")
	return nil
}

// RuleSetInfo 返回全部已注册 rule_set：tag → 是否为动态注册。
func (r *Router) RuleSetInfo() map[string]bool {
	r.ruleSetAccess.RLock()
	defer r.ruleSetAccess.RUnlock()
	result := make(map[string]bool, len(r.ruleSetMap))
	for tag := range r.ruleSetMap {
		result[tag] = r.dynamicRuleSets[tag]
	}
	return result
}
