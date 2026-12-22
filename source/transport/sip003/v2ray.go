package sip003

import (
	"context"
	"net"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/v2ray"
	"github.com/sagernet/sing-vmess"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func init() {
	RegisterPlugin("v2ray-plugin", newV2RayPlugin)
}

func newV2RayPlugin(ctx context.Context, pluginOpts Args, router adapter.Router, dialer N.Dialer, serverAddr M.Socksaddr) (Plugin, error) {
	var tlsOptions option.OutboundTLSOptions
	if _, loaded := pluginOpts.Get("tls"); loaded {
		tlsOptions.Enabled = true
	}
	if certPath, certLoaded := pluginOpts.Get("cert"); certLoaded {
		tlsOptions.CertificatePath = certPath
	}
	if certRaw, certLoaded := pluginOpts.Get("certRaw"); certLoaded {
		certHead := "-----BEGIN CERTIFICATE-----"
		certTail := "-----END CERTIFICATE-----"
		fixedCert := certHead + "\n" + certRaw + "\n" + certTail
		tlsOptions.Certificate = []string{fixedCert}
	}

	mode := "websocket"
	if modeOpt, loaded := pluginOpts.Get("mode"); loaded {
		mode = modeOpt
	}

	host := "cloudfront.com"
	path := "/"
	var maxEarlyData uint32

	if hostOpt, loaded := pluginOpts.Get("host"); loaded {
		host = hostOpt
		tlsOptions.ServerName = hostOpt
	}
	if pathOpt, loaded := pluginOpts.Get("path"); loaded {
		// 解析 path 中的 ed 参数: /path/?ed=2560 或 /path?ed=2560
		if idx := strings.Index(pathOpt, "?ed="); idx != -1 {
			edStr := pathOpt[idx+4:]
			restParams := ""
			// 处理可能的其他参数: ?ed=2560&foo=bar
			if endIdx := strings.Index(edStr, "&"); endIdx != -1 {
				restParams = edStr[endIdx:] // 保留 &foo=bar
				edStr = edStr[:endIdx]
			}
			if ed, err := strconv.ParseUint(edStr, 10, 32); err == nil {
				maxEarlyData = uint32(ed)
			}
			if restParams != "" {
				path = pathOpt[:idx] + "?" + restParams[1:] // 将 &foo=bar 转为 ?foo=bar
			} else {
				path = pathOpt[:idx]
			}
		} else if idx := strings.Index(pathOpt, "&ed="); idx != -1 {
			// 处理 ed 不是第一个参数的情况: /path?foo=bar&ed=2560
			edStr := pathOpt[idx+4:]
			if endIdx := strings.Index(edStr, "&"); endIdx != -1 {
				edStr = edStr[:endIdx]
			}
			if ed, err := strconv.ParseUint(edStr, 10, 32); err == nil {
				maxEarlyData = uint32(ed)
			}
			// 从 path 中移除 ed 参数
			path = pathOpt[:idx] + pathOpt[idx+4+len(edStr):]
		} else {
			path = pathOpt
		}
	}

	// 🔥 P-Box 修复: v2ray-plugin 的 `?ed=N` 语义是「用 Sec-WebSocket-Protocol 头承载早期数据」。
	// sing-box 的 websocket 客户端在 EarlyDataHeaderName 为空时走的是自有 legacy 模式：把 base64
	// 早期数据【追加到 URL 路径】(v2raywebsocket/conn.go:181-184)。Shadowsocks 首包必然带数据，
	// 于是每条连接的实际请求路径都变成 /path<base64>，Xray/v2ray 服务端按 /path 精确匹配直接
	// 404 —— 配了 `path=/xxx?ed=2048` 的节点全部不可用。未声明 ed 时保持空值（等价上游行为）。
	var earlyDataHeader string
	if maxEarlyData > 0 {
		earlyDataHeader = "Sec-WebSocket-Protocol"
	}

	var tlsClient tls.Config
	var err error
	if tlsOptions.Enabled {
		tlsClient, err = tls.NewClient(ctx, logger.NOP(), serverAddr.AddrString(), tlsOptions)
		if err != nil {
			return nil, err
		}
	}

	var mux int
	var transportOptions option.V2RayTransportOptions
	switch mode {
	case "websocket":
		transportOptions = option.V2RayTransportOptions{
			Type: C.V2RayTransportTypeWebsocket,
			WebsocketOptions: option.V2RayWebsocketOptions{
				Headers: map[string]badoption.Listable[string]{
					"Host": []string{host},
				},
				Path:                path,
				MaxEarlyData:        maxEarlyData,
				EarlyDataHeaderName: earlyDataHeader,
			},
		}
		if muxOpt, loaded := pluginOpts.Get("mux"); loaded {
			muxVal, err := strconv.Atoi(muxOpt)
			if err != nil {
				return nil, E.Cause(err, "parse mux value")
			}
			mux = muxVal
		} else {
			mux = 1
		}
	case "quic":
		transportOptions = option.V2RayTransportOptions{
			Type: C.V2RayTransportTypeQUIC,
		}
	default:
		return nil, E.New("v2ray-plugin: unknown mode: " + mode)
	}

	transport, err := v2ray.NewClientTransport(context.Background(), dialer, serverAddr, transportOptions, tlsClient)
	if err != nil {
		return nil, err
	}

	if mux > 0 {
		return &v2rayMuxWrapper{transport}, nil
	}

	return transport, nil
}

var _ Plugin = (*v2rayMuxWrapper)(nil)

type v2rayMuxWrapper struct {
	adapter.V2RayClientTransport
}

func (w *v2rayMuxWrapper) DialContext(ctx context.Context) (net.Conn, error) {
	conn, err := w.V2RayClientTransport.DialContext(ctx)
	if err != nil {
		return nil, err
	}
	return vmess.NewMuxConnWrapper(conn, vmess.MuxDestination), nil
}
