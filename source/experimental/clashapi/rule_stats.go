package clashapi

import (
	"net/http"

	"github.com/sagernet/sing-box/common/stats"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
)

// ruleStatsRouter 规则统计路由
func ruleStatsRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", getRuleStats)
	r.Delete("/", resetRuleStats)
	return r
}

// getRuleStats 获取规则命中统计
func getRuleStats(w http.ResponseWriter, r *http.Request) {
	statsSnapshot := stats.GetStats()
	render.JSON(w, r, render.M{
		"code": 0,
		"data": statsSnapshot,
	})
}

// resetRuleStats 重置规则统计
func resetRuleStats(w http.ResponseWriter, r *http.Request) {
	stats.Reset()
	render.JSON(w, r, render.M{
		"code":    0,
		"message": "Rule stats reset successfully",
	})
}
