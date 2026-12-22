package clashapi

// 🔥 P-Box: 动态规则集（rule_set）管理 API（零中断热载）
// GET    /rulesets        列出全部已注册 rule_set（tag → 是否动态注册）
// POST   /rulesets        注册一个 rule_set，body 为标准 option.RuleSet JSON
// DELETE /rulesets/{tag}  注销动态注册的 rule_set（仍被规则引用时拒绝）

import (
	"io"
	"net/http"
	"strings"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
)

func ruleSetRouter(server *Server) http.Handler {
	r := chi.NewRouter()
	r.Get("/", listRuleSets(server))
	r.Post("/", createRuleSet(server))
	r.Delete("/{tag}", deleteRuleSet(server))
	return r
}

// GET /rulesets
func listRuleSets(server *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		dynamicRouter := dynamicRouterFrom(server)
		if dynamicRouter == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("dynamic rule router not available"))
			return
		}
		render.JSON(w, r, render.M{
			"rule_sets": dynamicRouter.RuleSetInfo(),
		})
	}
}

// POST /rulesets
func createRuleSet(server *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		dynamicRouter := dynamicRouterFrom(server)
		if dynamicRouter == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("dynamic rule router not available"))
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("read body failed: "+err.Error()))
			return
		}
		var options option.RuleSet
		// option.RuleSet 有自定义 UnmarshalJSON（归一化 type、按扩展名推断 format）
		if err := json.Unmarshal(body, &options); err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("invalid rule-set: "+err.Error()))
			return
		}
		if err := dynamicRouter.CreateRuleSet(options); err != nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("create rule-set failed: "+err.Error()))
			return
		}
		// 1.14 起 Tag 为 Listable[string]，sing 的 F.ToString 不认识该类型会 panic；动态注册要求恰好一个 tag
		tag := strings.Join(options.Tag, ",")
		server.logger.Info("rule-set registered via API: ", tag, " (", options.Type, ")")
		render.Status(r, http.StatusCreated)
		render.JSON(w, r, render.M{"message": "created", "tag": tag})
	}
}

// DELETE /rulesets/{tag}
func deleteRuleSet(server *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		dynamicRouter := dynamicRouterFrom(server)
		if dynamicRouter == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("dynamic rule router not available"))
			return
		}
		tag := getEscapeParam(r, "tag")
		if tag == "" {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("tag is required"))
			return
		}
		if err := dynamicRouter.RemoveRuleSet(tag); err != nil {
			render.Status(r, http.StatusConflict)
			render.JSON(w, r, newError("remove rule-set failed: "+err.Error()))
			return
		}
		server.logger.Info("rule-set removed via API: ", tag)
		render.NoContent(w, r)
	}
}
