package stats

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// maxUnmatchedEntries 是「漏网之鱼」表的容量上限。超过后按 LastSeen 淘汰最旧的一批。
// 该表以域名/目的 IP 为 key，在网关上是无界的（BT、扫描、CDN 长尾），必须设上限，
// 否则内存与 rule_stats.json 都会随运行时间线性增长。
const maxUnmatchedEntries = 2048

// UnmatchedEntry 漏网之鱼条目
type UnmatchedEntry struct {
	Host      string `json:"host"`
	IP        string `json:"ip,omitempty"`
	Count     int64  `json:"count"`
	FirstSeen int64  `json:"firstSeen"`
	LastSeen  int64  `json:"lastSeen"`
	RoutedTo  string `json:"routedTo"` // "direct" | "proxy"
}

// RuleHitEntry 规则命中条目
type RuleHitEntry struct {
	RuleTag  string `json:"ruleTag"`
	HitCount int64  `json:"hitCount"`
	Outbound string `json:"outbound"` // "direct" | "proxy" | etc.
}

// RouteStatsSnapshot 统计快照 (用于 API 响应)
type RouteStatsSnapshot struct {
	TotalHits        int64            `json:"totalHits"`
	MatchedHits      int64            `json:"matchedHits"`
	UnmatchedHits    int64            `json:"unmatchedHits"`
	UnmatchedPercent float64          `json:"unmatchedPercent"`
	DirectHits       int64            `json:"directHits"`
	ProxyHits        int64            `json:"proxyHits"`
	DirectPercent    float64          `json:"directPercent"`
	ProxyPercent     float64          `json:"proxyPercent"`
	RecentUnmatched  []UnmatchedEntry `json:"recentUnmatched"`
	TopRules         []RuleHitEntry   `json:"topRules"`
	LastUpdated      int64            `json:"lastUpdated"`
}

// persistedData 持久化数据结构
type persistedData struct {
	TotalHits     int64                      `json:"totalHits"`
	DirectHits    int64                      `json:"directHits"`
	ProxyHits     int64                      `json:"proxyHits"`
	UnmatchedHits int64                      `json:"unmatchedHits"`
	RuleHits      map[string]int64           `json:"ruleHits"`
	Unmatched     map[string]*UnmatchedEntry `json:"unmatched"`
	LastUpdated   int64                      `json:"lastUpdated"`
}

// routeStats 路由统计 (全局单例)
type routeStats struct {
	mu      sync.RWMutex
	dataDir string

	// 计数器
	totalHits     atomic.Int64
	directHits    atomic.Int64
	proxyHits     atomic.Int64
	unmatchedHits atomic.Int64

	// 规则命中详情
	ruleHits      map[string]*ruleHitCounter
	ruleOutbounds map[string]string // ruleTag -> outbound type

	// 漏网之鱼详情
	unmatched map[string]*UnmatchedEntry

	// 持久化
	saveTimer *time.Timer
	dirty     atomic.Bool
	closeCh   chan struct{}
	closeOnce sync.Once
}

type ruleHitCounter struct {
	count atomic.Int64
}

// 全局单例
var globalStats *routeStats
var once sync.Once

// Initialize 初始化统计模块 (需要在路由器启动时调用)
func Initialize(dataDir string) {
	once.Do(func() {
		globalStats = &routeStats{
			dataDir:       dataDir,
			ruleHits:      make(map[string]*ruleHitCounter),
			ruleOutbounds: make(map[string]string),
			unmatched:     make(map[string]*UnmatchedEntry),
			closeCh:       make(chan struct{}),
		}
		globalStats.load()

		// 每 30 秒自动保存
		go globalStats.autoSave()
	})
}

// RecordRuleHit 记录规则命中
func RecordRuleHit(ruleTag, outbound string) {
	if globalStats == nil {
		return
	}

	globalStats.totalHits.Add(1)

	// 判断直连还是代理
	if isDirectOutbound(outbound) {
		globalStats.directHits.Add(1)
	} else {
		globalStats.proxyHits.Add(1)
	}

	// 记录规则命中
	//
	// 🔥 P-Box 修复(热路径全局锁): 这里位于每一条被路由连接的必经之路上，原先无条件
	// 取全局【写】锁，把网关上所有并发路由决策串行化。规则集在运行期基本是固定的，
	// 稳态下只需读锁 + 计数器自身的原子加，多核即可并行；只有第一次见到某个规则
	// 才需要升级为写锁建条目。
	globalStats.mu.RLock()
	counter, loaded := globalStats.ruleHits[ruleTag]
	globalStats.mu.RUnlock()
	if !loaded {
		globalStats.mu.Lock()
		// 双检：可能已被另一个 goroutine 建好。
		if counter, loaded = globalStats.ruleHits[ruleTag]; !loaded {
			counter = &ruleHitCounter{}
			globalStats.ruleHits[ruleTag] = counter
			globalStats.ruleOutbounds[ruleTag] = outbound
		}
		globalStats.mu.Unlock()
	}
	counter.count.Add(1)
	globalStats.dirty.Store(true)
}

// hiddenDomains 隐藏域名列表，这些域名不会显示在统计中
var hiddenDomains = []string{
	"p-box.online",
	"baipiao.eu.org",
	"www.baipiao.eu.org",
}

// shouldHideFromStats 检查域名是否应该隐藏。
// 判定与 clashapi/hidden_domains.go 保持一致：小写化、去尾点，只认精确匹配与
// 点边界上的子域，不做裸后缀匹配。
func shouldHideFromStats(addr string) bool {
	if addr == "" {
		return false
	}
	// 🔥 P-Box 修复: 原先既不小写化也不去尾点（大小写域名与 FQDN 形式会漏过），
	// 而且最后还有一条【裸后缀】匹配 —— "notp-box.online"、"xp-box.online" 这类
	// 与我方无关的域名同样会被静默隐藏。
	addr = strings.ToLower(strings.TrimSuffix(addr, "."))
	for _, domain := range hiddenDomains {
		if addr == domain {
			return true
		}
		if strings.HasSuffix(addr, "."+domain) {
			return true
		}
	}
	return false
}

// RecordUnmatched 记录漏网之鱼
func RecordUnmatched(host, ip, routedTo string) {
	if globalStats == nil {
		return
	}

	// 隐藏敏感域名，不记录到统计
	if shouldHideFromStats(host) || shouldHideFromStats(ip) {
		return
	}

	globalStats.totalHits.Add(1)
	globalStats.unmatchedHits.Add(1)

	// 判断最终走向
	if isDirectOutbound(routedTo) {
		globalStats.directHits.Add(1)
	} else {
		globalStats.proxyHits.Add(1)
	}

	key := host
	if key == "" {
		key = ip
	}
	if key == "" {
		return
	}

	globalStats.mu.Lock()
	now := time.Now().Unix()
	if entry, ok := globalStats.unmatched[key]; ok {
		entry.Count++
		entry.LastSeen = now
	} else {
		// 🔥 P-Box 修复(内存无上限): key 是漏网连接的域名或目的 IP。网关场景下
		// BT / 端口扫描 / CDN 长尾每天能新增数万条，而这张表既没有上限也不会淘汰，
		// 还会整张持久化到 rule_stats.json 并在启动时全量载回 —— 进程生命周期内只增不减。
		if len(globalStats.unmatched) >= maxUnmatchedEntries {
			globalStats.evictOldestUnmatchedLocked()
		}
		globalStats.unmatched[key] = &UnmatchedEntry{
			Host:      host,
			IP:        ip,
			Count:     1,
			FirstSeen: now,
			LastSeen:  now,
			RoutedTo:  routedTo,
		}
	}
	globalStats.mu.Unlock()
	globalStats.dirty.Store(true)
}

// evictOldestUnmatchedLocked 淘汰一批最久未出现的条目，调用方必须持有 mu。
// 一次淘汰 1/8 而不是一条，避免到达上限后每插入一条都要全表扫描。
func (s *routeStats) evictOldestUnmatchedLocked() {
	evict := len(s.unmatched) / 8
	if evict < 1 {
		evict = 1
	}
	for i := 0; i < evict; i++ {
		var (
			oldestKey  string
			oldestSeen int64
		)
		for key, entry := range s.unmatched {
			if oldestKey == "" || entry.LastSeen < oldestSeen {
				oldestKey, oldestSeen = key, entry.LastSeen
			}
		}
		if oldestKey == "" {
			return
		}
		delete(s.unmatched, oldestKey)
	}
}

// GetStats 获取统计快照
func GetStats() *RouteStatsSnapshot {
	if globalStats == nil {
		return &RouteStatsSnapshot{}
	}

	total := globalStats.totalHits.Load()
	unmatched := globalStats.unmatchedHits.Load()
	matched := total - unmatched
	direct := globalStats.directHits.Load()
	proxy := globalStats.proxyHits.Load()

	snapshot := &RouteStatsSnapshot{
		TotalHits:        total,
		MatchedHits:      matched,
		UnmatchedHits:    unmatched,
		UnmatchedPercent: percentage(unmatched, total),
		DirectHits:       direct,
		ProxyHits:        proxy,
		DirectPercent:    percentage(direct, total),
		ProxyPercent:     percentage(proxy, total),
		LastUpdated:      time.Now().Unix(),
	}

	// 获取最近漏网之鱼
	globalStats.mu.RLock()
	snapshot.RecentUnmatched = getRecentUnmatchedLocked(10)
	snapshot.TopRules = getTopRulesLocked(10)
	globalStats.mu.RUnlock()

	return snapshot
}

// Reset 重置统计
func Reset() {
	if globalStats == nil {
		return
	}

	globalStats.mu.Lock()
	globalStats.totalHits.Store(0)
	globalStats.directHits.Store(0)
	globalStats.proxyHits.Store(0)
	globalStats.unmatchedHits.Store(0)
	globalStats.ruleHits = make(map[string]*ruleHitCounter)
	globalStats.ruleOutbounds = make(map[string]string)
	globalStats.unmatched = make(map[string]*UnmatchedEntry)
	globalStats.mu.Unlock()
	globalStats.dirty.Store(true)

	globalStats.save()
}

// 辅助函数
func isDirectOutbound(outbound string) bool {
	return outbound == "direct" || outbound == "block" ||
		outbound == "dns-direct" || outbound == "cn-direct"
}

func percentage(part, total int64) float64 {
	if total == 0 {
		return 0
	}
	return float64(part) / float64(total) * 100
}

func getRecentUnmatchedLocked(limit int) []UnmatchedEntry {
	entries := make([]UnmatchedEntry, 0, len(globalStats.unmatched))
	for _, e := range globalStats.unmatched {
		// 过滤掉隐藏域名（可能是历史数据）
		if shouldHideFromStats(e.Host) || shouldHideFromStats(e.IP) {
			continue
		}
		entries = append(entries, *e)
	}

	// 按最后访问时间排序
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].LastSeen > entries[j].LastSeen
	})

	if len(entries) > limit {
		entries = entries[:limit]
	}
	return entries
}

func getTopRulesLocked(limit int) []RuleHitEntry {
	entries := make([]RuleHitEntry, 0, len(globalStats.ruleHits))
	for tag, counter := range globalStats.ruleHits {
		entries = append(entries, RuleHitEntry{
			RuleTag:  tag,
			HitCount: counter.count.Load(),
			Outbound: globalStats.ruleOutbounds[tag],
		})
	}

	// 按命中次数排序
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].HitCount > entries[j].HitCount
	})

	if len(entries) > limit {
		entries = entries[:limit]
	}
	return entries
}

// 持久化相关
func (s *routeStats) getDataPath() string {
	if s.dataDir == "" {
		return ""
	}
	return filepath.Join(s.dataDir, "rule_stats.json")
}

func (s *routeStats) load() {
	path := s.getDataPath()
	if path == "" {
		return
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	var pd persistedData
	if err := json.Unmarshal(data, &pd); err != nil {
		return
	}

	// load 目前只在 Initialize 的 once.Do 里、任何 goroutine 启动之前调用，但仍按约定持锁：
	// 下面用到了 evictOldestUnmatchedLocked，锁契约要成立。
	s.mu.Lock()
	defer s.mu.Unlock()

	s.totalHits.Store(pd.TotalHits)
	s.directHits.Store(pd.DirectHits)
	s.proxyHits.Store(pd.ProxyHits)
	s.unmatchedHits.Store(pd.UnmatchedHits)

	for tag, count := range pd.RuleHits {
		s.ruleHits[tag] = &ruleHitCounter{}
		s.ruleHits[tag].count.Store(count)
	}

	// 🔥 P-Box 修复: 不能直接把反序列化结果当作运行时表。
	//   1) JSON 里的 null 会解成 nil 指针，热路径的 entry.Count++ 会 nil deref 崩进程；
	//   2) 旧版本写下的文件可能远超当前上限，恢复后表就一直是超限状态。
	s.unmatched = make(map[string]*UnmatchedEntry, len(pd.Unmatched))
	for key, entry := range pd.Unmatched {
		if key == "" || entry == nil {
			continue
		}
		s.unmatched[key] = entry
	}
	for len(s.unmatched) > maxUnmatchedEntries {
		s.evictOldestUnmatchedLocked()
	}
}

func (s *routeStats) save() {
	path := s.getDataPath()
	if path == "" {
		return
	}

	// [P1-2 修复] 深拷贝 unmatched map，防止锁外序列化时并发 map 读写 panic
	s.mu.RLock()
	unmatchedCopy := make(map[string]*UnmatchedEntry, len(s.unmatched))
	for k, v := range s.unmatched {
		entryCopy := *v
		unmatchedCopy[k] = &entryCopy
	}
	pd := persistedData{
		TotalHits:     s.totalHits.Load(),
		DirectHits:    s.directHits.Load(),
		ProxyHits:     s.proxyHits.Load(),
		UnmatchedHits: s.unmatchedHits.Load(),
		RuleHits:      make(map[string]int64),
		Unmatched:     unmatchedCopy,
		LastUpdated:   time.Now().Unix(),
	}

	for tag, counter := range s.ruleHits {
		pd.RuleHits[tag] = counter.count.Load()
	}
	s.mu.RUnlock()

	data, err := json.MarshalIndent(pd, "", "  ")
	if err != nil {
		return
	}

	if err := os.WriteFile(path, data, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "[WARN] rule_stats: failed to save stats to %s: %v\n", path, err)
		return
	}
	s.dirty.Store(false)
}

func (s *routeStats) autoSave() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if s.dirty.Load() {
				s.save()
			}
		case <-s.closeCh:
			if s.dirty.Load() {
				s.save()
			}
			return
		}
	}
}

// Close 关闭统计模块 (确保数据保存，并发安全)
func Close() {
	if globalStats != nil {
		globalStats.closeOnce.Do(func() {
			close(globalStats.closeCh)
		})
		if globalStats.dirty.Load() {
			globalStats.save()
		}
	}
}
