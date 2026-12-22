package clashapi

// 🔥 P-Box: 动态路由规则管理 API（零中断热载）
// POST   /rules          创建一组规则  {"id":"...","position":"after_dns","rules":[...]}
// PUT    /rules/{id}     原子替换该 id 下的全部规则（不存在则创建；rules 为空等价删除）
// DELETE /rules/{id}     删除该 id 下的全部规则
// GET    /rules/dynamic  列出已登记的规则 id 与条数

import (
	"io"
	"net/http"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/go-chi/render"
)

// pboxDynamicRouter 由 P-Box 魔改的 route.Router 实现（避免改 adapter.Router 接口）
type pboxDynamicRouter interface {
	CreateRules(id string, options []option.Rule, position string) error
	ReplaceRules(id string, options []option.Rule) error
	RemoveRules(id string) error
	DynamicRuleIDs() map[string]int
	CreateRuleSet(options option.RuleSet) error
	RemoveRuleSet(tag string) error
	RuleSetInfo() map[string]bool
}

type dynamicRulesRequest struct {
	ID       string        `json:"id"`
	Position string        `json:"position,omitempty"`
	Rules    []option.Rule `json:"rules"`
}

func decodeDynamicRulesRequest(r *http.Request) (*dynamicRulesRequest, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	var request dynamicRulesRequest
	// option.Rule 有自定义 UnmarshalJSON（含 action/条件的多态解析），必须走 sing 的 json
	if err := json.Unmarshal(body, &request); err != nil {
		return nil, err
	}
	return &request, nil
}

func dynamicRouterFrom(server *Server) pboxDynamicRouter {
	if server.router == nil {
		return nil
	}
	dynamicRouter, ok := server.router.(pboxDynamicRouter)
	if !ok {
		return nil
	}
	return dynamicRouter
}

// GET /rules/dynamic
func listDynamicRules(server *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		dynamicRouter := dynamicRouterFrom(server)
		if dynamicRouter == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("dynamic rule router not available"))
			return
		}
		render.JSON(w, r, render.M{
			"rules": dynamicRouter.DynamicRuleIDs(),
		})
	}
}

// POST /rules
func createDynamicRules(server *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		dynamicRouter := dynamicRouterFrom(server)
		if dynamicRouter == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("dynamic rule router not available"))
			return
		}
		request, err := decodeDynamicRulesRequest(r)
		if err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("invalid request: "+err.Error()))
			return
		}
		if request.ID == "" {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("id is required"))
			return
		}
		if err := dynamicRouter.CreateRules(request.ID, request.Rules, request.Position); err != nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("create rules failed: "+err.Error()))
			return
		}
		server.logger.Info("rules created via API: ", request.ID, " (", len(request.Rules), " rules)")
		render.Status(r, http.StatusCreated)
		render.JSON(w, r, render.M{"message": "created", "id": request.ID, "count": len(request.Rules)})
	}
}

// PUT /rules/{id}
func replaceDynamicRules(server *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		dynamicRouter := dynamicRouterFrom(server)
		if dynamicRouter == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("dynamic rule router not available"))
			return
		}
		id := getEscapeParam(r, "id")
		if id == "" {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("id is required"))
			return
		}
		request, err := decodeDynamicRulesRequest(r)
		if err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("invalid request: "+err.Error()))
			return
		}
		if err := dynamicRouter.ReplaceRules(id, request.Rules); err != nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("replace rules failed: "+err.Error()))
			return
		}
		server.logger.Info("rules replaced via API: ", id, " (", len(request.Rules), " rules)")
		render.JSON(w, r, render.M{"message": "replaced", "id": id, "count": len(request.Rules)})
	}
}

// DELETE /rules/{id}
func deleteDynamicRules(server *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		dynamicRouter := dynamicRouterFrom(server)
		if dynamicRouter == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("dynamic rule router not available"))
			return
		}
		id := getEscapeParam(r, "id")
		if id == "" {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("id is required"))
			return
		}
		if err := dynamicRouter.RemoveRules(id); err != nil {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, newError("remove rules failed: "+err.Error()))
			return
		}
		server.logger.Info("rules removed via API: ", id)
		render.NoContent(w, r)
	}
}
