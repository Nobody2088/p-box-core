package clashapi

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badjson"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
)

func groupRouter(server *Server) http.Handler {
	r := chi.NewRouter()
	r.Get("/", getGroups(server))
	r.Route("/{name}", func(r chi.Router) {
		r.Use(parseProxyName, findProxyByName(server))
		r.Get("/", getGroup(server))
		r.Get("/delay", getGroupDelay(server))
		// 🔥 P-Box: 动态分组管理 API
		r.Put("/members", updateGroupMembers(server))
		r.Put("/strategy", updateGroupStrategy(server))
		r.Get("/status", getGroupStatus(server))
	})
	return r
}

func getGroups(server *Server) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		groups := common.Map(common.Filter(server.outbound.Outbounds(), func(it adapter.Outbound) bool {
			_, isGroup := it.(adapter.GroupView)
			return isGroup
		}), func(it adapter.Outbound) *badjson.JSONObject {
			return proxyInfo(server, it)
		})
		render.JSON(w, r, render.M{
			"proxies": groups,
		})
	}
}

func getGroup(server *Server) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		proxy := r.Context().Value(CtxKeyProxy).(adapter.Outbound)
		if _, ok := proxy.(adapter.GroupView); ok {
			render.JSON(w, r, proxyInfo(server, proxy))
			return
		}
		render.Status(r, http.StatusNotFound)
		render.JSON(w, r, ErrNotFound)
	}
}

func getGroupDelay(server *Server) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		proxy := r.Context().Value(CtxKeyProxy).(adapter.Outbound)
		outboundGroup, ok := proxy.(adapter.GroupView)
		if !ok {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, ErrNotFound)
			return
		}

		query := r.URL.Query()
		url := query.Get("url")
		if strings.HasPrefix(url, "http://") {
			url = ""
		}
		timeout, err := strconv.ParseInt(query.Get("timeout"), 10, 32)
		if err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, ErrBadRequest)
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), time.Millisecond*time.Duration(timeout))
		defer cancel()

		var result map[string]uint16
		if urlTestGroup, isURLTestGroup := outboundGroup.(adapter.URLTestGroup); isURLTestGroup {
			result, err = urlTestGroup.URLTest(ctx)
		} else {
			outbounds := common.FilterNotNil(common.Map(outboundGroup.All(), func(it string) adapter.Outbound {
				itOutbound, _ := server.outbound.Outbound(it)
				return itOutbound
			}))
			result = group.URLTestOutbounds(ctx, server.outbound, server.urlTestHistory, server.logger, outbounds, url, 0, true)
		}

		if err != nil {
			render.Status(r, http.StatusGatewayTimeout)
			render.JSON(w, r, newError(err.Error()))
			return
		}

		render.JSON(w, r, result)
	}
}

// 🔥 P-Box: PUT /group/{name}/members - 动态添加/移除分组成员
func updateGroupMembers(server *Server) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		proxy := r.Context().Value(CtxKeyProxy).(adapter.Outbound)
		dynamicGroup, ok := proxy.(adapter.DynamicGroup)
		if !ok {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("group does not support dynamic members"))
			return
		}

		var req struct {
			Action string `json:"action"` // "add" or "remove"
			Tag    string `json:"tag"`
		}
		if err := render.DecodeJSON(r.Body, &req); err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, ErrBadRequest)
			return
		}

		var err error
		switch req.Action {
		case "add":
			err = dynamicGroup.AddMember(req.Tag)
		case "remove":
			err = dynamicGroup.RemoveMember(req.Tag)
		default:
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("action must be 'add' or 'remove'"))
			return
		}

		if err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError(err.Error()))
			return
		}

		render.NoContent(w, r)
	}
}

// 🔥 P-Box: PUT /group/{name}/strategy - 切换负载均衡策略
func updateGroupStrategy(server *Server) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		proxy := r.Context().Value(CtxKeyProxy).(adapter.Outbound)
		lbGroup, ok := proxy.(adapter.LoadBalanceGroup)
		if !ok {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError("group does not support strategy switching"))
			return
		}

		var req struct {
			Strategy string `json:"strategy"`
		}
		if err := render.DecodeJSON(r.Body, &req); err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, ErrBadRequest)
			return
		}

		if err := lbGroup.SetStrategy(req.Strategy); err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError(err.Error()))
			return
		}

		render.NoContent(w, r)
	}
}

// 🔥 P-Box: GET /group/{name}/status - 查询分组详细状态
func getGroupStatus(server *Server) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		proxy := r.Context().Value(CtxKeyProxy).(adapter.Outbound)

		// 尝试 LoadBalanceGroup
		if lbGroup, ok := proxy.(adapter.LoadBalanceGroup); ok {
			render.JSON(w, r, lbGroup.Status())
			return
		}

		// 尝试 Failover (通过自定义方法)
		if fo, ok := proxy.(*group.Failover); ok {
			render.JSON(w, r, fo.Status())
			return
		}

		// 普通 OutboundGroup
		if og, ok := proxy.(adapter.GroupView); ok {
			render.JSON(w, r, render.M{
				"type": proxy.Type(),
				"now":  groupNow(og),
				"all":  og.All(),
			})
			return
		}

		render.Status(r, http.StatusNotFound)
		render.JSON(w, r, ErrNotFound)
	}
}
