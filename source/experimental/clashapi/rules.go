package clashapi

import (
	"net/http"

	"github.com/sagernet/sing-box/adapter"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
)

// 🔥 P-Box 魔改: 签名改为接收 *Server，以挂载动态规则管理端点（需要 logger）
func ruleRouter(server *Server) http.Handler {
	r := chi.NewRouter()
	r.Get("/", getRules(server.router))
	// 🔥 P-Box: 动态规则管理（零中断热载）。
	// 写端点仅在 allowMutation（设了 secret 或只监听环回）时挂载 —— 无鉴权地暴露给
	// 局域网等于把整机分流交给任何人改写。只读的 /dynamic 不受限。
	r.Get("/dynamic", listDynamicRules(server))
	if server.allowMutation {
		r.Post("/", createDynamicRules(server))
		r.Put("/{id}", replaceDynamicRules(server))
		r.Delete("/{id}", deleteDynamicRules(server))
	}
	return r
}

type Rule struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
}

func getRules(router adapter.Router) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		rawRules := router.Rules()

		var rules []Rule
		for _, rule := range rawRules {
			rules = append(rules, Rule{
				Type:    rule.Type(),
				Payload: rule.String(),
				Proxy:   rule.Action().String(),
			})
		}
		render.JSON(w, r, render.M{
			"rules": rules,
		})
	}
}
