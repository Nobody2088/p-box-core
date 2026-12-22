package option

import (
	"context"
	"net/netip"
	"reflect"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/schema"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

type RawDNSOptions struct {
	Servers        []DNSServerOptions `json:"servers,omitempty"`
	Rules          []DNSRule          `json:"rules,omitempty"`
	Final          string             `json:"final,omitempty" reference:"dns_server"`
	ReverseMapping bool               `json:"reverse_mapping,omitempty"`
	DNSClientOptions
}

type DNSOptions struct {
	RawDNSOptions
}

const (
	legacyDNSFakeIPRemovedMessage = "legacy DNS fakeip options are deprecated in sing-box 1.12.0 and removed in sing-box 1.14.0, checkout migration: https://sing-box.sagernet.org/migration/#migrate-to-new-dns-server-formats"
	legacyDNSServerRemovedMessage = "legacy DNS server formats are deprecated in sing-box 1.12.0 and removed in sing-box 1.14.0, checkout migration: https://sing-box.sagernet.org/migration/#migrate-to-new-dns-server-formats"
)

type removedLegacyDNSOptions struct {
	FakeIP json.RawMessage `json:"fakeip,omitempty"`
}

func (o *DNSOptions) UnmarshalJSONContext(ctx context.Context, content []byte) error {
	var legacyOptions removedLegacyDNSOptions
	err := json.UnmarshalContext(ctx, content, &legacyOptions)
	if err != nil {
		return err
	}
	if len(legacyOptions.FakeIP) != 0 {
		return E.New(legacyDNSFakeIPRemovedMessage)
	}
	return badjson.UnmarshallExcludedContext(ctx, content, legacyOptions, &o.RawDNSOptions)
}

func (o DNSOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	return builder.Define("DNS", func() (*schema.Node, error) {
		node := schema.StrictObject()
		err := builder.FlattenStruct(node, reflect.TypeFor[RawDNSOptions]())
		if err != nil {
			return nil, err
		}
		return node, nil
	})
}

type DNSClientOptions struct {
	Strategy         DomainStrategy        `json:"strategy,omitempty"`
	Timeout          badoption.Duration    `json:"timeout,omitempty"`
	DisableCache     bool                  `json:"disable_cache,omitempty"`
	DisableExpire    bool                  `json:"disable_expire,omitempty"`
	IndependentCache bool                  `json:"independent_cache,omitempty" schema:"omit"`
	CacheCapacity    uint32                `json:"cache_capacity,omitempty"`
	Optimistic       *OptimisticDNSOptions `json:"optimistic,omitempty"`
	ClientSubnet     *badoption.Prefixable `json:"client_subnet,omitempty"`

	// P-Box 魔改: 缓存持久化配置 (参考 MosDNS)
	// 启用后，DNS 缓存会定期写入磁盘，重启后自动恢复
	CachePersistence         bool   `json:"cache_persistence,omitempty"`          // 启用缓存持久化
	CachePersistenceFile     string `json:"cache_persistence_file,omitempty"`     // 持久化文件路径
	CachePersistenceInterval int    `json:"cache_persistence_interval,omitempty"` // 持久化间隔(秒)，默认 600

	// P-Box 魔改: Singleflight 去重 (参考 MosDNS)
	// 启用后，相同的 DNS 查询会合并为一个，减少重复请求
	SingleflightEnabled bool `json:"singleflight_enabled,omitempty"` // 启用 Singleflight

	// P-Box 魔改: Lazy Cache 配置 (参考 MosDNS)
	// 启用后，过期缓存仍可短暂返回，同时后台异步刷新
	LazyCacheEnabled bool `json:"lazy_cache_enabled,omitempty"` // 启用 Lazy Cache
	LazyCacheTTL     int  `json:"lazy_cache_ttl,omitempty"`     // Lazy TTL (秒)，默认 300

	// P-Box 魔改: 并发竞速配置
	// 启用后，会同时向多个 DNS 服务器发送查询，选择最快的成功响应
	Concurrent      bool `json:"concurrent,omitempty"`
	ConcurrentCount int  `json:"concurrent_count,omitempty"` // 并发服务器数量，默认 3

	// P-Box 魔改: Fallback 配置
	// 当主 DNS 服务器响应被检测为污染时，自动切换到 Fallback 服务器
	FallbackServers   []string              `json:"fallback_servers,omitempty"` // Fallback DNS 服务器标签列表
	FallbackFilter    *FallbackFilterOption `json:"fallback_filter,omitempty"`
	FallbackThreshold int                   `json:"fallback_threshold,omitempty"` // Fast Fallback 超时阈值 (毫秒)

	// P-Box 魔改: Pipeline 连接复用 (RFC 7766)
	// 指针语义：nil / 缺省 = 启用（保持历史池化行为）；显式 false = 每次查询使用独立连接，不复用。
	PipelineEnabled *bool `json:"pipeline_enabled,omitempty"`

	// P-Box 魔改: 同族冗余回退
	// 主 DNS 服务器查询失败时，自动改用同族（tag 形如 `<base>` / `<base>-<N>`，如 dns-cn / dns-cn-2 / dns-cn-3）
	// 的备用服务器重试。同族服务器出自同一份配置分组、走同一出站、属同一信任级，因此不会像跨族竞速那样引入污染。
	// 指针语义：nil / 缺省 = 启用；显式 false = 关闭，主服务器失败即失败。
	SameFamilyFallback *bool `json:"same_family_fallback,omitempty"`
}

// FallbackFilterOption DNS 污染检测配置 (P-Box 魔改)
type FallbackFilterOption struct {
	// 启用 GeoIP 检测，非目标国家的 IP 视为污染
	GeoIP bool `json:"geoip,omitempty"`
	// 目标国家代码，如 "CN"，非此国家的 IP 视为污染
	GeoIPCode string `json:"geoip_code,omitempty"`
	// GeoIP 数据库路径（MaxMind GeoLite2-Country 格式）。留空则在工作目录下依次探测
	// country.mmdb / geoip.mmdb / GeoLite2-Country.mmdb。
	GeoIPPath string `json:"geoip_path,omitempty"`
	// IPCIDR 黑名单，匹配的 IP 视为污染
	IPCIDR []string `json:"ipcidr,omitempty"`
}

type _OptimisticDNSOptions struct {
	Enabled bool               `json:"enabled,omitempty"`
	Timeout badoption.Duration `json:"timeout,omitempty"`
}

type OptimisticDNSOptions _OptimisticDNSOptions

func (o OptimisticDNSOptions) MarshalJSON() ([]byte, error) {
	if o.Timeout == 0 {
		return json.Marshal(o.Enabled)
	}
	return json.Marshal(_OptimisticDNSOptions(o))
}

func (o *OptimisticDNSOptions) UnmarshalJSON(bytes []byte) error {
	err := json.Unmarshal(bytes, &o.Enabled)
	if err == nil {
		return nil
	}
	return json.UnmarshalDisallowUnknownFields(bytes, (*_OptimisticDNSOptions)(o))
}

func (o OptimisticDNSOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	objectForm := schema.StrictObject()
	err := builder.FlattenStruct(objectForm, reflect.TypeFor[OptimisticDNSOptions]())
	if err != nil {
		return nil, err
	}
	return schema.AnyOf(schema.BooleanNode(), objectForm), nil
}

type DNSTransportOptionsRegistry interface {
	OptionTypes() []string
	CreateOptions(transportType string) (any, bool)
}
type _DNSServerOptions struct {
	Type    string `json:"type,omitempty"`
	Tag     string `json:"tag,omitempty"`
	Options any    `json:"-"`
}

type DNSServerOptions _DNSServerOptions

func (o *DNSServerOptions) MarshalJSONContext(ctx context.Context) ([]byte, error) {
	return badjson.MarshallObjectsContext(ctx, (*_DNSServerOptions)(o), o.Options)
}

func (o *DNSServerOptions) UnmarshalJSONContext(ctx context.Context, content []byte) error {
	err := json.UnmarshalContext(ctx, content, (*_DNSServerOptions)(o))
	if err != nil {
		return err
	}
	registry := service.FromContext[DNSTransportOptionsRegistry](ctx)
	if registry == nil {
		return E.New("missing DNS transport options registry in context")
	}
	var options any
	switch o.Type {
	case "", C.DNSTypeLegacy:
		return E.New(legacyDNSServerRemovedMessage)
	default:
		var loaded bool
		options, loaded = registry.CreateOptions(o.Type)
		if !loaded {
			return E.New("unknown transport type: ", o.Type)
		}
	}
	err = badjson.UnmarshallExcludedContext(ctx, content, (*_DNSServerOptions)(o), options)
	if err != nil {
		return err
	}
	o.Options = options
	return nil
}

func (o DNSServerOptions) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	return builder.Define("DNSServer", func() (*schema.Node, error) {
		registry := service.FromContext[DNSTransportOptionsRegistry](builder.Context())
		if registry == nil {
			return nil, E.New("missing DNS transport options registry in context")
		}
		return registryUnion(builder, registry, nil, true)
	})
}

type DNSServerAddressOptions struct {
	Server     string `json:"server"`
	ServerPort uint16 `json:"server_port,omitempty"`
}

func (o DNSServerAddressOptions) Build() M.Socksaddr {
	return M.ParseSocksaddrHostPort(o.Server, o.ServerPort)
}

func (o DNSServerAddressOptions) ServerIsDomain() bool {
	return o.Build().IsDomain()
}

func (o *DNSServerAddressOptions) TakeServerOptions() ServerOptions {
	return ServerOptions(*o)
}

func (o *DNSServerAddressOptions) ReplaceServerOptions(options ServerOptions) {
	*o = DNSServerAddressOptions(options)
}

type HostsDNSServerOptions struct {
	Path       badoption.Listable[string]                                `json:"path,omitempty"`
	Predefined *badjson.TypedMap[string, badoption.Listable[netip.Addr]] `json:"predefined,omitempty"`
}

type RawLocalDNSServerOptions struct {
	DialerOptions
}

type LocalDNSServerOptions struct {
	RawLocalDNSServerOptions
	PreferGo       bool                       `json:"prefer_go,omitempty"`
	NeighborDomain badoption.Listable[string] `json:"neighbor_domain,omitempty"`
}

type RemoteDNSServerOptions struct {
	RawLocalDNSServerOptions
	DNSServerAddressOptions
}

type RemoteTLSDNSServerOptions struct {
	RemoteDNSServerOptions
	OutboundTLSOptionsContainer
}

type RemoteHTTPSDNSServerOptions struct {
	RemoteTLSDNSServerOptions
	Path    string               `json:"path,omitempty"`
	Method  string               `json:"method,omitempty"`
	Headers badoption.HTTPHeader `json:"headers,omitempty"`
}

type FakeIPDNSServerOptions struct {
	Inet4Range *badoption.Prefix `json:"inet4_range,omitempty" examples:"198.18.0.0/15"`
	Inet6Range *badoption.Prefix `json:"inet6_range,omitempty" examples:"2001:2::/48"`
}

type DHCPDNSServerOptions struct {
	LocalDNSServerOptions
	Interface string `json:"interface,omitempty"`
}

type MDNSDNSServerOptions struct {
	LocalDNSServerOptions
	Interface badoption.Listable[string] `json:"interface,omitempty"`
}
