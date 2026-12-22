package dns

import (
	"net/netip"
	"strings"

	"github.com/sagernet/sing/common/logger"

	mDNS "github.com/miekg/dns"
	"go4.org/netipx"
)

// FallbackFilter DNS 污染检测器
// P-Box 魔改: Fallback Filter 实现污染检测
// 支持三种检测方式：
// 1. 保留 IP 检测：私有地址、回环地址、多播地址等
// 2. IPCIDR 黑名单：特定 IP 段视为污染
// 3. GeoIP 检测：非目标国家的 IP 视为污染（需要外部 GeoIP 查询函数）
type FallbackFilter struct {
	// 启用 GeoIP 检测
	geoIPEnabled bool
	// 目标国家代码（如 "CN"），非此国家的 IP 视为污染
	geoIPCode string
	// GeoIP 查询函数，由外部注入
	geoIPLookup func(ip netip.Addr) string

	// IPCIDR 黑名单
	ipcidrSet *netipx.IPSet

	// 日志
	logger logger.ContextLogger
}

// FallbackFilterOptions 污染检测配置
type FallbackFilterOptions struct {
	// 启用 GeoIP 检测
	GeoIP bool `json:"geoip,omitempty"`
	// 目标国家代码，非此国家的 IP 视为污染
	GeoIPCode string `json:"geoip_code,omitempty"`
	// IPCIDR 黑名单，匹配的 IP 视为污染
	IPCIDR []string `json:"ipcidr,omitempty"`
}

// NewFallbackFilter 创建污染检测器
func NewFallbackFilter(options FallbackFilterOptions, geoIPLookup func(ip netip.Addr) string, logger logger.ContextLogger) (*FallbackFilter, error) {
	filter := &FallbackFilter{
		geoIPEnabled: options.GeoIP,
		geoIPCode:    strings.ToUpper(options.GeoIPCode),
		geoIPLookup:  geoIPLookup,
		logger:       logger,
	}

	// 解析 IPCIDR 黑名单
	if len(options.IPCIDR) > 0 {
		var builder netipx.IPSetBuilder
		for _, cidr := range options.IPCIDR {
			cidr = strings.TrimSpace(cidr)
			if cidr == "" {
				continue
			}
			prefix, err := netip.ParsePrefix(cidr)
			if err != nil {
				// 尝试解析为单个 IP
				ip, ipErr := netip.ParseAddr(cidr)
				if ipErr != nil {
					return nil, err
				}
				if ip.Is4() {
					prefix = netip.PrefixFrom(ip, 32)
				} else {
					prefix = netip.PrefixFrom(ip, 128)
				}
			}
			builder.AddPrefix(prefix)
		}
		ipset, err := builder.IPSet()
		if err != nil {
			return nil, err
		}
		filter.ipcidrSet = ipset
	}

	return filter, nil
}

// IsPolluted 检测 DNS 响应是否被污染
func (f *FallbackFilter) IsPolluted(msg *mDNS.Msg) bool {
	return f.IsPollutedWithGeoIP(msg, true)
}

// IsPollutedWithGeoIP 与 IsPolluted 相同，但可以单独关掉 GeoIP 那一档判定。
//
// 🔥 P-Box 修复(GeoIP 判据用反): 「非 geoip_code 国家即污染」只有在该查询本就应当解析到
// 那个国家时才成立。走境外 DNS 的查询解析出境外 IP 完全正常，若一并套用 CN 判据会把每个
// 境外域名都判成污染。调用方据此只对直连族上游放开 GeoIP 判定，其余仍走保留 IP + IPCIDR。
func (f *FallbackFilter) IsPollutedWithGeoIP(msg *mDNS.Msg, allowGeoIP bool) bool {
	if msg == nil {
		return false
	}

	addrs := MessageToAddresses(msg)
	if len(addrs) == 0 {
		return false
	}

	for _, addr := range addrs {
		if f.isAddressPollutedWithGeoIP(addr, allowGeoIP) {
			return true
		}
	}

	return false
}

// IsPollutedAddresses 检测 IP 地址列表是否被污染
func (f *FallbackFilter) IsPollutedAddresses(addrs []netip.Addr) bool {
	for _, addr := range addrs {
		if f.isAddressPolluted(addr) {
			return true
		}
	}
	return false
}

// isAddressPolluted 检测单个 IP 是否被污染
func (f *FallbackFilter) isAddressPolluted(addr netip.Addr) bool {
	return f.isAddressPollutedWithGeoIP(addr, true)
}

func (f *FallbackFilter) isAddressPollutedWithGeoIP(addr netip.Addr, allowGeoIP bool) bool {
	if !addr.IsValid() {
		return true // 无效地址视为污染
	}

	// 1. 保留 IP 检测
	if f.isReservedIP(addr) {
		if f.logger != nil {
			f.logger.Debug("DNS pollution detected: reserved IP ", addr)
		}
		return true
	}

	// 2. IPCIDR 黑名单检测
	if f.ipcidrSet != nil && f.ipcidrSet.Contains(addr) {
		if f.logger != nil {
			f.logger.Debug("DNS pollution detected: IP in blacklist ", addr)
		}
		return true
	}

	// 3. GeoIP 检测
	if allowGeoIP && f.geoIPEnabled && f.geoIPLookup != nil && f.geoIPCode != "" {
		country := f.geoIPLookup(addr)
		// 如果是私有地址，跳过 GeoIP 检测
		if f.isPrivateIP(addr) {
			return false
		}
		// 非目标国家视为污染
		if country != "" && !strings.EqualFold(country, f.geoIPCode) {
			if f.logger != nil {
				f.logger.Debug("DNS pollution detected: IP ", addr, " is from ", country, ", expected ", f.geoIPCode)
			}
			return true
		}
	}

	return false
}

// isReservedIP 检测是否为保留 IP（不应出现在公网 DNS 响应中的地址）
// 🔥 P-Box 修复: 0.0.0.0/::(unspecified) 与 127.0.0.0/8/::1(loopback) 不再判为污染——
// 它们是国内 DNS / AdGuard 类上游对广告域名的合法 sinkhole 拦截应答；若判污染会触发
// fallback 用代理 DNS 把广告域名"解污染"回真实 IP，等于拆掉基于 DNS 的广告拦截。
func (f *FallbackFilter) isReservedIP(addr netip.Addr) bool {
	// 无效地址
	if !addr.IsValid() {
		return true
	}
	// 多播地址
	if addr.IsMulticast() {
		return true
	}
	// 链路本地地址
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}

	// IPv4 特殊保留地址
	if addr.Is4() {
		ip4 := addr.As4()
		// 240.0.0.0/4 - 保留地址（E 类地址）
		if ip4[0] >= 240 {
			return true
		}
		// 0.0.0.0/8 - 当前网络（0.0.0.0 本身是 sinkhole 应答，已在上方豁免）
		if ip4[0] == 0 && !addr.IsUnspecified() {
			return true
		}
	}

	return false
}

// isPrivateIP 检测是否为私有 IP
func (f *FallbackFilter) isPrivateIP(addr netip.Addr) bool {
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast()
}

// GetDefaultIPCIDRBlacklist 获取默认的 IPCIDR 黑名单
// 这些是常见的 DNS 污染返回的假 IP
func GetDefaultIPCIDRBlacklist() []string {
	return []string{
		// 保留地址段
		"240.0.0.0/4",        // E 类保留地址
		"0.0.0.0/8",          // 当前网络
		"127.0.0.0/8",        // 回环地址
		"224.0.0.0/4",        // 多播地址
		"255.255.255.255/32", // 广播地址

		// 常见的 DNS 污染返回的假 IP
		"1.1.1.1/32", // 有时被污染返回
		"8.8.8.8/32", // 有时被污染返回
		"8.8.4.4/32", // 有时被污染返回

		// 一些已知的污染 IP
		"4.36.66.178/32",
		"8.7.198.45/32",
		"37.61.54.158/32",
		"46.82.174.68/32",
		"59.24.3.173/32",
		"64.33.88.161/32",
		"64.33.99.47/32",
		"64.66.163.251/32",
		"65.104.202.252/32",
		"65.160.219.113/32",
		"66.45.252.237/32",
		"72.14.205.99/32",
		"72.14.205.104/32",
		"78.16.49.15/32",
		"93.46.8.89/32",
		"128.121.126.139/32",
		"159.106.121.75/32",
		"169.132.13.103/32",
		"192.67.198.6/32",
		"202.106.1.2/32",
		"202.181.7.85/32",
		"203.98.7.65/32",
		"203.161.230.171/32",
		"207.12.88.98/32",
		"208.56.31.43/32",
		"209.36.73.33/32",
		"209.145.54.50/32",
		"209.220.30.174/32",
		"211.94.66.147/32",
		"213.169.251.35/32",
		"216.221.188.182/32",
		"216.234.179.13/32",
		"243.185.187.39/32",
	}
}
