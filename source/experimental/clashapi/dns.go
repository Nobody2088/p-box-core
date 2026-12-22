package clashapi

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
	"github.com/miekg/dns"
)

func dnsRouter(router adapter.DNSRouter, allowMutation bool) http.Handler {
	r := chi.NewRouter()
	r.Get("/query", queryDNS(router))
	r.Get("/stats", dnsStats(router))
	r.Get("/enhanced-stats", dnsEnhancedStats(router))
	// P-Box 魔改: DNS 缓存管理端点
	r.Get("/cache/entries", dnsCacheEntries(router))
	r.Get("/cache/hit-history", dnsCacheHitHistory(router))
	// 清空缓存是变更操作，无鉴权暴露给局域网时不挂载（详见 Server.allowMutation）。
	if allowMutation {
		r.Delete("/cache", dnsFlushCache(router))
	}
	return r
}

// DNSStatsResponse DNS 统计响应 (P-Box 增强版)
type DNSStatsResponse struct {
	TotalQueries       int64   `json:"total_queries"`
	SuccessQueries     int64   `json:"success_queries"`
	CachedQueries      int64   `json:"cached_queries"`
	FakeIPQueries      int64   `json:"fakeip_queries"`
	LazyHitQueries     int64   `json:"lazy_hit_queries"`
	SingleflightMerged int64   `json:"singleflight_merged"`
	FallbackTriggered  int64   `json:"fallback_triggered"` // 🔥 P-Box: 污染 fallback 触发数（此前 /stats 未透出，前端拿不到）
	SuccessRate        float64 `json:"success_rate"`
	HitRate            float64 `json:"hit_rate"`
}

// dnsStatsProvider P-Box 魔改: DNS 路由可选 stats 接口，避免与官方 adapter.DNSRouter 强耦合
type dnsStatsProvider interface {
	GetDNSStats() (total, success, cached int64)
}

func getDNSStats(router adapter.DNSRouter) (total, success, cached int64) {
	if statsRouter, ok := router.(dnsStatsProvider); ok {
		return statsRouter.GetDNSStats()
	}
	return 0, 0, 0
}

func dnsStats(router adapter.DNSRouter) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		total, success, cached := getDNSStats(router)

		var successRate, hitRate float64
		if total > 0 {
			successRate = float64(success) / float64(total) * 100
			hitRate = float64(cached) / float64(total) * 100
		}

		resp := DNSStatsResponse{
			TotalQueries:   total,
			SuccessQueries: success,
			CachedQueries:  cached,
			SuccessRate:    successRate,
			HitRate:        hitRate,
		}

		// P-Box 魔改: 尝试获取增强统计
		if enhancedRouter, ok := router.(interface {
			GetEnhancedStats() map[string]int64
		}); ok {
			stats := enhancedRouter.GetEnhancedStats()
			resp.FakeIPQueries = stats["fakeip"]
			resp.LazyHitQueries = stats["lazy_hit"]
			resp.SingleflightMerged = stats["singleflight_merged"]
			resp.FallbackTriggered = stats["fallback_triggered"]
		}

		render.JSON(w, r, resp)
	}
}

// EnhancedDNSStatsResponse 增强 DNS 统计响应 (P-Box 魔改)
type EnhancedDNSStatsResponse struct {
	Total              int64   `json:"total"`
	Success            int64   `json:"success"`
	Cached             int64   `json:"cached"`
	FakeIP             int64   `json:"fakeip"`
	LazyHit            int64   `json:"lazy_hit"`
	SingleflightMerged int64   `json:"singleflight_merged"`
	FallbackTriggered  int64   `json:"fallback_triggered"`
	SuccessRate        float64 `json:"success_rate"`
	CacheHitRate       float64 `json:"cache_hit_rate"`
}

// dnsEnhancedStats 增强 DNS 统计端点 (P-Box 魔改)
func dnsEnhancedStats(router adapter.DNSRouter) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		total, success, cached := getDNSStats(router)

		var successRate, cacheHitRate float64
		if total > 0 {
			successRate = float64(success) / float64(total) * 100
			cacheHitRate = float64(cached) / float64(total) * 100
		}

		// 尝试获取增强统计（如果 router 实现了该接口）
		var fakeIP, lazyHit, singleflightMerged, fallbackTriggered int64
		if enhancedRouter, ok := router.(interface {
			GetEnhancedStats() map[string]int64
		}); ok {
			stats := enhancedRouter.GetEnhancedStats()
			fakeIP = stats["fakeip"]
			lazyHit = stats["lazy_hit"]
			singleflightMerged = stats["singleflight_merged"]
			fallbackTriggered = stats["fallback_triggered"]
		}

		render.JSON(w, r, EnhancedDNSStatsResponse{
			Total:              total,
			Success:            success,
			Cached:             cached,
			FakeIP:             fakeIP,
			LazyHit:            lazyHit,
			SingleflightMerged: singleflightMerged,
			FallbackTriggered:  fallbackTriggered,
			SuccessRate:        successRate,
			CacheHitRate:       cacheHitRate,
		})
	}
}

func queryDNS(router adapter.DNSRouter) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		qTypeStr := r.URL.Query().Get("type")
		if qTypeStr == "" {
			qTypeStr = "A"
		}

		qType, exist := dns.StringToType[qTypeStr]
		if !exist {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("invalid query type"))
			return
		}

		// P-Box 魔改: 创建带有查询信息的 context
		baseCtx, cancel := context.WithTimeout(context.Background(), C.DNSTimeout)
		defer cancel()
		ctx, _ := adapter.ContextWithDNSQueryInfo(baseCtx)

		msg := dns.Msg{}
		msg.SetQuestion(dns.Fqdn(name), qType)
		resp, err := router.Exchange(ctx, &msg, adapter.DNSQueryOptions{DisableReverseMapping: true})
		if err != nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError(err.Error()))
			return
		}

		responseData := render.M{
			"Status":   resp.Rcode,
			"Question": resp.Question,
			"Server":   "internal",
			"TC":       resp.Truncated,
			"RD":       resp.RecursionDesired,
			"RA":       resp.RecursionAvailable,
			"AD":       resp.AuthenticatedData,
			"CD":       resp.CheckingDisabled,
		}

		rr2Json := func(rr dns.RR) render.M {
			header := rr.Header()
			return render.M{
				"name": header.Name,
				"type": header.Rrtype,
				"TTL":  header.Ttl,
				"data": rr.String()[len(header.String()):],
			}
		}

		if len(resp.Answer) > 0 {
			responseData["Answer"] = common.Map(resp.Answer, rr2Json)
		}
		if len(resp.Ns) > 0 {
			responseData["Authority"] = common.Map(resp.Ns, rr2Json)
		}
		if len(resp.Extra) > 0 {
			responseData["Additional"] = common.Map(resp.Extra, rr2Json)
		}

		// P-Box 魔改: 从 context 获取出站信息
		if queryInfo := adapter.DNSQueryInfoFromContext(ctx); queryInfo != nil && queryInfo.OutboundType != "" {
			responseData["Outbound"] = render.M{
				"type": queryInfo.OutboundType,
				"name": queryInfo.OutboundName,
			}
			if queryInfo.RuleIndex >= 0 && queryInfo.RuleDescription != "" {
				responseData["MatchedRule"] = render.M{
					"index":       queryInfo.RuleIndex,
					"description": queryInfo.RuleDescription,
				}
			}
			if queryInfo.TransportTag != "" {
				responseData["DNSServer"] = render.M{
					"tag":  queryInfo.TransportTag,
					"type": queryInfo.TransportType,
				}
			}
			responseData["Cached"] = queryInfo.Cached
		}

		render.JSON(w, r, responseData)
	}
}

// P-Box 魔改: DNS 缓存条目响应
type CacheEntryResponse struct {
	Domain    string   `json:"domain"`
	Type      uint16   `json:"type"`
	TypeName  string   `json:"typeName"`
	Answers   []string `json:"answers"`
	TTL       uint32   `json:"ttl"`
	ExpireAt  int64    `json:"expireAt"`
	CreatedAt int64    `json:"createdAt"`
}

// P-Box 魔改: 获取 DNS 缓存明细
func dnsCacheEntries(router adapter.DNSRouter) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		entries := []CacheEntryResponse{}

		// 尝试获取缓存条目（使用接口方式调用）
		// 定义一个只包含方法签名的接口，不依赖具体类型
		type cacheEntriesProvider interface {
			GetAPICacheEntriesRaw() []map[string]interface{}
		}
		// 先尝试直接断言到 dns.Router 的方法
		if cacheRouter, ok := router.(interface {
			GetCacheEntriesJSON() ([]byte, error)
		}); ok {
			data, err := cacheRouter.GetCacheEntriesJSON()
			if err == nil && len(data) > 0 {
				// 解析 JSON
				var rawEntries []CacheEntryResponse
				if json.Unmarshal(data, &rawEntries) == nil {
					entries = rawEntries
				}
			}
		}

		// 🔥 P-Box: 过滤隐藏域名
		var filteredEntries []CacheEntryResponse
		for _, entry := range entries {
			if !isHiddenDomain(entry.Domain) {
				filteredEntries = append(filteredEntries, entry)
			}
		}
		entries = filteredEntries

		render.JSON(w, r, render.M{
			"entries": entries,
			"total":   len(entries),
		})
	}
}

// P-Box 魔改: 获取缓存命中历史
func dnsCacheHitHistory(router adapter.DNSRouter) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		var history []render.M

		// 🔥 P-Box(P0): 删除原第一个类型断言死分支——它要求 router 实现返回【匿名 struct 切片】的
		//   GetCacheHitHistory，而真实 Router 返回具名 []CacheHitRecord，接口方法签名按类型精确匹配 →
		//   该断言恒 false、永不命中，纯死代码。直接走 JSON 兜底（GetCacheHitHistoryJSON 真实存在）。
		if jsonRouter, ok := router.(interface {
			GetCacheHitHistoryJSON() ([]byte, error)
		}); ok {
			data, err := jsonRouter.GetCacheHitHistoryJSON()
			if err == nil && len(data) > 0 {
				var rawHistory []render.M
				if json.Unmarshal(data, &rawHistory) == nil {
					// 🔥 P-Box: 过滤隐藏域名
					for _, h := range rawHistory {
						if domain, ok := h["domain"].(string); ok && isHiddenDomain(domain) {
							continue
						}
						history = append(history, h)
					}
				}
			}
		}

		render.JSON(w, r, render.M{
			"history": history,
			"total":   len(history),
		})
	}
}

// P-Box 魔改: 清空 DNS 缓存
func dnsFlushCache(router adapter.DNSRouter) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		if router != nil {
			router.ClearCache()
		}
		render.NoContent(w, r)
	}
}
