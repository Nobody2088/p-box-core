package clashapi

import (
	"encoding/json"
	"net/http"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
)

// inboundInfo 简化的 inbound 信息
type inboundInfo struct {
	Tag     string `json:"tag"`
	Type    string `json:"type"`
	Running bool   `json:"running"`
}

// inboundRouter 创建 inbound 管理路由
func inboundRouter(server *Server) http.Handler {
	r := chi.NewRouter()
	r.Get("/", listInbounds(server))
	r.Get("/{tag}", getInbound(server))
	r.Post("/", createInbound(server))
	r.Delete("/{tag}", deleteInbound(server))
	r.Put("/{tag}/enable", enableInbound(server))
	r.Put("/{tag}/disable", disableInbound(server))
	return r
}

// listInbounds 列出所有 inbound
func listInbounds(server *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		inboundManager := service.FromContext[adapter.InboundManager](server.ctx)
		if inboundManager == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("inbound manager not available"))
			return
		}

		inbounds := inboundManager.Inbounds()
		result := make([]inboundInfo, 0, len(inbounds))
		for _, inbound := range inbounds {
			result = append(result, inboundInfo{
				Tag:     inbound.Tag(),
				Type:    inbound.Type(),
				Running: true, // 如果在列表中就是运行中
			})
		}

		render.JSON(w, r, render.M{
			"inbounds": result,
		})
	}
}

// getInbound 获取指定 inbound 信息
func getInbound(server *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tag := chi.URLParam(r, "tag")
		inboundManager := service.FromContext[adapter.InboundManager](server.ctx)
		if inboundManager == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("inbound manager not available"))
			return
		}

		inbound, ok := inboundManager.Get(tag)
		if !ok {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, newError("inbound not found: "+tag))
			return
		}

		render.JSON(w, r, inboundInfo{
			Tag:     inbound.Tag(),
			Type:    inbound.Type(),
			Running: true,
		})
	}
}

// CreateInboundRequest 创建 inbound 请求
type CreateInboundRequest struct {
	Tag     string          `json:"tag"`
	Type    string          `json:"type"`
	Options json.RawMessage `json:"options"`
}

// createInbound 创建新的 inbound
func createInbound(server *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req CreateInboundRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("invalid request: "+err.Error()))
			return
		}

		if req.Tag == "" {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("tag is required"))
			return
		}

		if req.Type == "" {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("type is required"))
			return
		}

		inboundManager := service.FromContext[adapter.InboundManager](server.ctx)
		if inboundManager == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("inbound manager not available"))
			return
		}

		// 检查是否已存在
		if _, exists := inboundManager.Get(req.Tag); exists {
			render.Status(r, http.StatusConflict)
			render.JSON(w, r, newError("inbound already exists: "+req.Tag))
			return
		}

		// 解析 inbound options
		registry := service.FromContext[adapter.InboundRegistry](server.ctx)
		if registry == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("inbound registry not available"))
			return
		}

		inboundOptions, loaded := registry.CreateOptions(req.Type)
		if !loaded {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("unknown inbound type: "+req.Type))
			return
		}

		if len(req.Options) > 0 {
			if err := json.Unmarshal(req.Options, inboundOptions); err != nil {
				render.Status(r, http.StatusBadRequest)
				render.JSON(w, r, newError("invalid options: "+err.Error()))
				return
			}
		}

		// 创建 inbound
		router := service.FromContext[adapter.Router](server.ctx)
		if router == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("router not available"))
			return
		}

		// 检查 logFactory 是否可用
		if server.logFactory == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("log factory not available"))
			return
		}

		// 使用 logFactory 创建 context logger
		inboundLogger := server.logFactory.NewLogger("inbound/" + req.Type + "[" + req.Tag + "]")
		if err := inboundManager.Create(server.ctx, router, inboundLogger, req.Tag, req.Type, inboundOptions); err != nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("create inbound failed: "+err.Error()))
			return
		}

		render.JSON(w, r, render.M{
			"message": "inbound created successfully",
			"tag":     req.Tag,
		})
	}
}

// deleteInbound 删除 inbound
func deleteInbound(server *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tag := chi.URLParam(r, "tag")
		inboundManager := service.FromContext[adapter.InboundManager](server.ctx)
		if inboundManager == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("inbound manager not available"))
			return
		}

		// 检查是否存在
		if _, exists := inboundManager.Get(tag); !exists {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, newError("inbound not found: "+tag))
			return
		}

		// 删除 inbound
		if err := inboundManager.Remove(tag); err != nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("delete inbound failed: "+err.Error()))
			return
		}

		render.JSON(w, r, render.M{
			"message": "inbound deleted successfully",
			"tag":     tag,
		})
	}
}

// enableInbound 启用 inbound（遍历所有启动阶段）
func enableInbound(server *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tag := chi.URLParam(r, "tag")
		inboundManager := service.FromContext[adapter.InboundManager](server.ctx)
		if inboundManager == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("inbound manager not available"))
			return
		}

		_, ok := inboundManager.Get(tag)
		if !ok {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, newError("inbound not found: "+tag))
			return
		}

		// Manager.Create already started all stages. Enabling a live inbound is idempotent.
		render.JSON(w, r, render.M{
			"message": "inbound enabled",
			"tag":     tag,
		})
	}
}

// disableInbound 禁用 inbound（实际上是删除，因为 Close 后无法重新启用）
// NOTE: sing-box 的 inbound Close 后无法再次 Start，所以禁用等同于删除
func disableInbound(server *Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tag := chi.URLParam(r, "tag")
		inboundManager := service.FromContext[adapter.InboundManager](server.ctx)
		if inboundManager == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("inbound manager not available"))
			return
		}

		// 检查是否存在
		if _, exists := inboundManager.Get(tag); !exists {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, newError("inbound not found: "+tag))
			return
		}

		// 删除 inbound（会自动调用 Close）
		if err := inboundManager.Remove(tag); err != nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("disable inbound failed: "+err.Error()))
			return
		}

		render.JSON(w, r, render.M{
			"message": "inbound disabled (removed)",
			"tag":     tag,
		})
	}
}
