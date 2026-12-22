package clashapi

// 🔥 P-Box: 动态 Outbound 管理 API + 健康探针
// 支持运行时创建/删除 outbound，无需重启核心

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/sagernet/sing-box/adapter"
	sjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
)

func outboundRouter(server *Server) http.Handler {
	r := chi.NewRouter()
	// GET /outbounds - 列出所有 outbound
	r.Get("/", listOutbounds(server))
	// POST /outbounds - 创建新 outbound
	r.Post("/", createOutbound(server))
	// DELETE /outbounds/{tag} - 删除 outbound
	r.Delete("/{tag}", deleteOutbound(server))
	return r
}

// GET /outbounds - 列出所有 outbound 的基本信息
func listOutbounds(server *Server) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		// 🔥 P-Box 修复: nil 检查防止 panic
		if server.outbound == nil {
			render.JSON(w, r, render.M{"outbounds": []interface{}{}})
			return
		}
		outbounds := server.outbound.Outbounds()
		result := make([]map[string]interface{}, 0, len(outbounds))
		for _, ob := range outbounds {
			if ob.Tag() == "" {
				continue
			}
			result = append(result, map[string]interface{}{
				"tag":     ob.Tag(),
				"type":    ob.Type(),
				"network": ob.Network(),
			})
		}
		render.JSON(w, r, render.M{"outbounds": result})
	}
}

// POST /outbounds - 动态创建 outbound
// Body: {"tag": "my-ss", "type": "shadowsocks", "options": {...}}
func createOutbound(server *Server) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Tag     string          `json:"tag"`
			Type    string          `json:"type"`
			Options json.RawMessage `json:"options"`
		}
		if err := render.DecodeJSON(r.Body, &req); err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, ErrBadRequest)
			return
		}

		if req.Tag == "" || req.Type == "" {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("tag and type are required"))
			return
		}

		// 检查是否已存在
		if _, exists := server.outbound.Outbound(req.Tag); exists {
			render.Status(r, http.StatusConflict)
			render.JSON(w, r, newError("outbound already exists: "+req.Tag))
			return
		}

		// 解析 options
		// 🔥 P-Box 修复(必 panic): 原实现把 req.Options 解成 map[string]interface{} 直接交给
		// OutboundManager.Create，而 registry 内部是无 ok 的类型断言 rawOptions.(*Options)，
		// 任何一次调用都会 panic（被 net/http 吞掉，表现为连接被切断、无响应），端点等同不可用。
		// 必须先经 registry.CreateOptions 拿到该类型真正的 options 结构体指针再解码。
		registry := service.FromContext[adapter.OutboundRegistry](server.ctx)
		if registry == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("outbound registry not available"))
			return
		}
		options, loaded := registry.CreateOptions(req.Type)
		if !loaded {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("unknown outbound type: "+req.Type))
			return
		}
		if len(req.Options) > 0 {
			// 用带 context 的解码：outbound options 内嵌的 DialerOptions 等实现了
			// UnmarshalJSONContext，标准 json.Unmarshal 会丢掉这些字段的解析。
			if err := sjson.UnmarshalContext(server.ctx, req.Options, options); err != nil {
				render.Status(r, http.StatusBadRequest)
				render.JSON(w, r, newError("invalid options: "+err.Error()))
				return
			}
		}

		// 🔥 P-Box 修复: nil 检查防止 logFactory 未初始化时 panic
		if server.logFactory == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("log factory not available"))
			return
		}

		// 使用 logFactory 创建 ContextLogger（OutboundManager.Create 需要）
		outboundLogger := server.logFactory.NewLogger("outbound/" + req.Tag)
		if err := server.outbound.Create(
			server.ctx,
			server.router,
			outboundLogger,
			req.Tag,
			req.Type,
			options,
		); err != nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("create outbound failed: "+err.Error()))
			return
		}

		server.logger.Info("outbound created via API: ", req.Tag, " (", req.Type, ")")
		render.Status(r, http.StatusCreated)
		render.JSON(w, r, render.M{"message": "created", "tag": req.Tag})
	}
}

// DELETE /outbounds/{tag} - 动态删除 outbound
func deleteOutbound(server *Server) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		tag := getEscapeParam(r, "tag")
		if tag == "" {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("tag is required"))
			return
		}

		// 🔥 P-Box 修复: nil 检查
		if server.outbound == nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("outbound manager not available"))
			return
		}
		if _, exists := server.outbound.Outbound(tag); !exists {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, newError("outbound not found: "+tag))
			return
		}

		if err := server.outbound.Remove(tag); err != nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError("remove outbound failed: "+err.Error()))
			return
		}

		server.logger.Info("outbound removed via API: ", tag)
		render.NoContent(w, r)
	}
}

// 🔥 P-Box: 健康探针 API
func healthRouter(server *Server) http.Handler {
	r := chi.NewRouter()
	r.Get("/", healthCheck(server))
	return r
}

// GET /healthz - 核心存活检测
func healthCheck(server *Server) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		// 🔥 P-Box 修复: nil 检查
		if server.outbound == nil {
			render.JSON(w, r, render.M{
				"status":    "ok",
				"timestamp": time.Now().Format(time.RFC3339),
				"outbounds": 0,
			})
			return
		}
		outbounds := server.outbound.Outbounds()
		render.JSON(w, r, render.M{
			"status":    "ok",
			"timestamp": time.Now().Format(time.RFC3339),
			"outbounds": len(outbounds),
		})
	}
}
