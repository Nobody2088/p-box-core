package option

import (
	"strconv"
	"strings"
	"reflect"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/schema"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/common/json/badoption"
)

type _V2RayTransportOptions struct {
	Type               string                  `json:"type" enum:"http,ws,quic,grpc,httpupgrade"`
	HTTPOptions        V2RayHTTPOptions        `json:"-"`
	WebsocketOptions   V2RayWebsocketOptions   `json:"-"`
	QUICOptions        V2RayQUICOptions        `json:"-"`
	GRPCOptions        V2RayGRPCOptions        `json:"-"`
	HTTPUpgradeOptions V2RayHTTPUpgradeOptions `json:"-"`
	XHTTPOptions       V2RayXHTTPOptions       `json:"-"` // XHTTP/SplitHTTP 传输选项
}

type V2RayTransportOptions _V2RayTransportOptions

func (o V2RayTransportOptions) MarshalJSON() ([]byte, error) {
	var v any
	switch o.Type {
	case C.V2RayTransportTypeHTTP:
		v = o.HTTPOptions
	case C.V2RayTransportTypeWebsocket:
		v = o.WebsocketOptions
	case C.V2RayTransportTypeQUIC:
		v = o.QUICOptions
	case C.V2RayTransportTypeGRPC:
		v = o.GRPCOptions
	case C.V2RayTransportTypeHTTPUpgrade:
		v = o.HTTPUpgradeOptions
	case C.V2RayTransportTypeXHTTP, C.V2RayTransportTypeSplitHTTP:
		v = o.XHTTPOptions
	case "":
		return nil, E.New("missing transport type")
	default:
		return nil, E.New("unknown transport type: " + o.Type)
	}
	return badjson.MarshallObjects(_V2RayTransportOptions(o), v)
}

func (o *V2RayTransportOptions) UnmarshalJSON(bytes []byte) error {
	err := json.Unmarshal(bytes, (*_V2RayTransportOptions)(o))
	if err != nil {
		return err
	}
	var v any
	switch o.Type {
	case C.V2RayTransportTypeHTTP:
		v = &o.HTTPOptions
	case C.V2RayTransportTypeWebsocket:
		v = &o.WebsocketOptions
	case C.V2RayTransportTypeQUIC:
		v = &o.QUICOptions
	case C.V2RayTransportTypeGRPC:
		v = &o.GRPCOptions
	case C.V2RayTransportTypeHTTPUpgrade:
		v = &o.HTTPUpgradeOptions
	case C.V2RayTransportTypeXHTTP, C.V2RayTransportTypeSplitHTTP:
		v = &o.XHTTPOptions
	default:
		return E.New("unknown transport type: " + o.Type)
	}
	err = badjson.UnmarshallExcluded(bytes, (*_V2RayTransportOptions)(o), v)
	if err != nil {
		return err
	}
	return nil
}

func (o V2RayTransportOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	return builder.Define("V2RayTransport", func() (*schema.Node, error) {
		return schema.DiscriminatedUnion(builder, "type", true, []schema.UnionVariant{
			{Value: C.V2RayTransportTypeHTTP, StructType: reflect.TypeFor[V2RayHTTPOptions]()},
			{Value: C.V2RayTransportTypeWebsocket, StructType: reflect.TypeFor[V2RayWebsocketOptions]()},
			{Value: C.V2RayTransportTypeQUIC, StructType: reflect.TypeFor[V2RayQUICOptions]()},
			{Value: C.V2RayTransportTypeGRPC, StructType: reflect.TypeFor[V2RayGRPCOptions]()},
			{Value: C.V2RayTransportTypeHTTPUpgrade, StructType: reflect.TypeFor[V2RayHTTPUpgradeOptions]()},
		}, nil)
	})
}

type V2RayHTTPOptions struct {
	Host        badoption.Listable[string] `json:"host,omitempty"`
	Path        string                     `json:"path,omitempty"`
	Method      string                     `json:"method,omitempty"`
	Headers     badoption.HTTPHeader       `json:"headers,omitempty"`
	IdleTimeout badoption.Duration         `json:"idle_timeout,omitempty"`
	PingTimeout badoption.Duration         `json:"ping_timeout,omitempty"`
}

type V2RayWebsocketOptions struct {
	Path                string               `json:"path,omitempty"`
	Headers             badoption.HTTPHeader `json:"headers,omitempty"`
	MaxEarlyData        uint32               `json:"max_early_data,omitempty"`
	EarlyDataHeaderName string               `json:"early_data_header_name,omitempty"`
}

type V2RayQUICOptions struct{}

type V2RayGRPCOptions struct {
	ServiceName         string             `json:"service_name,omitempty"`
	IdleTimeout         badoption.Duration `json:"idle_timeout,omitempty"`
	PingTimeout         badoption.Duration `json:"ping_timeout,omitempty"`
	PermitWithoutStream bool               `json:"permit_without_stream,omitempty"`
	ForceLite           bool               `json:"-"` // for test
}

type V2RayHTTPUpgradeOptions struct {
	Host    string               `json:"host,omitempty"`
	Path    string               `json:"path,omitempty"`
	Headers badoption.HTTPHeader `json:"headers,omitempty"`
}

// V2RayXHTTPOptions XHTTP/SplitHTTP 传输选项 (兼容 Xray-core)
// 支持三种模式: auto, packet-up, stream-up, stream-one
type V2RayXHTTPOptions struct {
	Host    string               `json:"host,omitempty"`
	Path    string               `json:"path,omitempty"`
	Headers badoption.HTTPHeader `json:"headers,omitempty"`
	// Mode 传输模式: auto(默认), packet-up, stream-up, stream-one
	Mode string `json:"mode,omitempty"`
	// Extra 额外参数 (用于高级配置)
	Extra *V2RayXHTTPExtraOptions `json:"extra,omitempty"`
}

// V2RayXHTTPExtraOptions XHTTP 额外配置选项
type V2RayXHTTPExtraOptions struct {
	// NoGRPCHeader 不发送 gRPC 头部
	NoGRPCHeader bool `json:"noGRPCHeader,omitempty"`
	// NoSSEHeader 不发送 SSE 头部
	NoSSEHeader bool `json:"noSSEHeader,omitempty"`
	// XPaddingBytes 填充字节范围
	XPaddingBytes *RangeConfig `json:"xPaddingBytes,omitempty"`
	// ScMaxEachPostBytes 每个 POST 请求最大字节数
	ScMaxEachPostBytes *RangeConfig `json:"scMaxEachPostBytes,omitempty"`
	// ScMinPostsIntervalMs POST 请求最小间隔(毫秒)
	ScMinPostsIntervalMs *RangeConfig `json:"scMinPostsIntervalMs,omitempty"`
	// ScMaxBufferedPosts 最大缓冲 POST 数量
	ScMaxBufferedPosts int64 `json:"scMaxBufferedPosts,omitempty"`
	// ScStreamUpServerSecs stream-up 模式服务器端超时时间(秒)
	// xray-core 用于控制 stream-up 模式的上传连接超时
	ScStreamUpServerSecs *RangeConfig `json:"scStreamUpServerSecs,omitempty"`
	// Xmux 多路复用配置
	Xmux *XmuxConfig `json:"xmux,omitempty"`
}

// RangeConfig 范围配置 (用于随机化)
// 兼容 xray-core 的多种格式:
//   - 字符串范围: "100-1000"
//   - 字符串单值: "1000000"
//   - 整数: 1000000
//   - 对象: {"from": 100, "to": 1000}
type RangeConfig struct {
	From int32 `json:"from,omitempty"`
	To   int32 `json:"to,omitempty"`
}

// UnmarshalJSON implements json.Unmarshaler
// 支持 xray-core 的 Int32Range 格式
func (r *RangeConfig) UnmarshalJSON(data []byte) error {
	// 尝试解析为字符串 (xray-core 格式: "100-1000" 或 "1000000")
	var strVal string
	if err := json.Unmarshal(data, &strVal); err == nil {
		return r.parseString(strVal)
	}

	// 尝试解析为整数
	var intVal int32
	if err := json.Unmarshal(data, &intVal); err == nil {
		r.From = intVal
		r.To = intVal
		return nil
	}

	// 尝试解析为对象 {"from": x, "to": y}
	type rangeConfigRaw struct {
		From int32 `json:"from,omitempty"`
		To   int32 `json:"to,omitempty"`
	}
	var objVal rangeConfigRaw
	if err := json.Unmarshal(data, &objVal); err == nil {
		r.From = objVal.From
		r.To = objVal.To
		// 确保 From <= To
		if r.From > r.To {
			r.From, r.To = r.To, r.From
		}
		return nil
	}

	return E.New("invalid range config format, expected string like \"100-1000\", integer, or object")
}

// parseString 解析字符串格式的范围
// 支持格式: "100-1000", "1000000", "-100-500" (负数), "-1919--810" (两个负数)
func (r *RangeConfig) parseString(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		r.From = 0
		r.To = 0
		return nil
	}

	// 尝试解析为单个数字
	if val, err := strconv.ParseInt(s, 10, 32); err == nil {
		r.From = int32(val)
		r.To = int32(val)
		return nil
	}

	// 解析范围格式 "from-to"
	// 处理负数情况: "-100-500", "-1919--810"
	var parts []string
	if strings.HasPrefix(s, "-") {
		// 以负数开头，需要特殊处理
		// 找到第二个 '-' (分隔符)
		rest := s[1:]
		idx := strings.Index(rest, "-")
		if idx == -1 {
			// 只是一个负数
			if val, err := strconv.ParseInt(s, 10, 32); err == nil {
				r.From = int32(val)
				r.To = int32(val)
				return nil
			}
			return E.New("invalid range string: ", s)
		}
		parts = []string{"-" + rest[:idx], rest[idx+1:]}
	} else {
		parts = strings.SplitN(s, "-", 2)
	}

	if len(parts) != 2 {
		return E.New("invalid range string: ", s)
	}

	from, err := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 32)
	if err != nil {
		return E.New("invalid range from value: ", parts[0])
	}
	to, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 32)
	if err != nil {
		return E.New("invalid range to value: ", parts[1])
	}

	r.From = int32(from)
	r.To = int32(to)

	// 确保 From <= To (与 xray-core Int32Range 行为一致)
	if r.From > r.To {
		r.From, r.To = r.To, r.From
	}

	return nil
}

// XmuxConfig XHTTP 多路复用配置
type XmuxConfig struct {
	MaxConcurrency   *RangeConfig `json:"maxConcurrency,omitempty"`
	MaxConnections   *RangeConfig `json:"maxConnections,omitempty"`
	CMaxReuseTimes   *RangeConfig `json:"cMaxReuseTimes,omitempty"`
	HMaxRequestTimes *RangeConfig `json:"hMaxRequestTimes,omitempty"`
	HMaxReusableSecs *RangeConfig `json:"hMaxReusableSecs,omitempty"`
	HKeepAlivePeriod int64        `json:"hKeepAlivePeriod,omitempty"`
}
