//go:build linux

package redirect

import (
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strings"

	"github.com/sagernet/sing-box/log"
)

const (
	// TPROXY 路由表和 fwmark
	// 注意: PROXY_FWMARK 用于 TPROXY 路由标记，与 routing_mark (出站流量标记) 不同
	// routing_mark 由配置文件指定，用于标记 sing-box 出站流量避免被 iptables 二次捕获
	PROXY_FWMARK      = "0x2d0" // 720 - TPROXY 路由标记
	PROXY_ROUTE_TABLE = "0x2d0" // 720 - TPROXY 路由表

	// 默认出站流量标记 - 与 P-BOX config_serializer.go 中的 SingBoxRoutingMark 一致
	DEFAULT_ROUTING_MARK = 354 // 0x162

	// nobody 用户 UID - 用于绕过 TProxy 捕获，pbox-tcping/cfip 以此用户运行
	NOBODY_UID = 65534
)

type TProxyIPTables struct {
	logger        log.ContextLogger
	tproxyPort    uint16
	dnsPort       uint16
	interfaceName string
	bypass        []string
	dnsRedirect   bool
	routingMark   uint32
	enabled       bool
	hasIP6        bool // [P-Box] 是否已设置 IPv6(ip6tables) 规则，供 Cleanup 对称清理
}

func NewTProxyIPTables(logger log.ContextLogger) *TProxyIPTables {
	return &TProxyIPTables{
		logger: logger,
	}
}

func (t *TProxyIPTables) Setup(interfaceName string, bypass []string, tproxyPort uint16, dnsRedirect bool, dnsPort uint16, routingMark uint32) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("auto_iptables only supports Linux")
	}

	if _, err := exec.LookPath("iptables"); err != nil {
		return fmt.Errorf("iptables command not found: %w", err)
	}

	if interfaceName == "" {
		interfaceName = "lo"
	}

	t.interfaceName = interfaceName
	t.tproxyPort = tproxyPort
	t.dnsPort = dnsPort
	t.bypass = bypass
	t.dnsRedirect = dnsRedirect
	t.routingMark = routingMark
	if t.routingMark == 0 {
		t.routingMark = DEFAULT_ROUTING_MARK // 354 (0x162) - 与 P-BOX 配置一致
	}

	// [P-Box] NOTRACK优化：绕开conntrack提升SYN扫描性能
	t.execCmd(fmt.Sprintf("iptables -t raw -A OUTPUT -m owner --uid-owner %d -p tcp --syn -j CT --notrack", NOBODY_UID))

	// add route (与 mihomo 完全一致)
	// 关键：TProxy 路由表必须使用 lo 回环接口，不能用物理接口
	//
	// 🔥 P-Box 修复(半配置致主机失联): 策略路由是 TPROXY 生效的前提。若这两条失败而
	// 下面的 mangle 规则成功，被打上 fwmark 的流量查不到本地路由表，会直接进黑洞 ——
	// 网关上表现为整机断网。这里必须硬失败并回滚。
	// 幂等: 重复 add 会返回 "File exists"，所以先无条件删一次再添加。
	t.execCmd(fmt.Sprintf("ip -f inet rule del fwmark %s lookup %s", PROXY_FWMARK, PROXY_ROUTE_TABLE))
	if err := t.execCmdChecked(fmt.Sprintf("ip -f inet rule add fwmark %s lookup %s", PROXY_FWMARK, PROXY_ROUTE_TABLE)); err != nil {
		t.Cleanup()
		return fmt.Errorf("tproxy: add policy routing rule: %w", err)
	}
	t.execCmd(fmt.Sprintf("ip -f inet route del local default dev lo table %s", PROXY_ROUTE_TABLE))
	if err := t.execCmdChecked(fmt.Sprintf("ip -f inet route add local default dev lo table %s", PROXY_ROUTE_TABLE)); err != nil {
		t.Cleanup()
		return fmt.Errorf("tproxy: add local route: %w", err)
	}

	// set FORWARD (与 mihomo 完全一致)
	if interfaceName != "lo" {
		t.execCmd("sysctl -w net.ipv4.ip_forward=1")
		t.execCmd(fmt.Sprintf("iptables -t filter -A FORWARD -o %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", interfaceName))
		t.execCmd(fmt.Sprintf("iptables -t filter -A FORWARD -o %s -j ACCEPT", interfaceName))
		t.execCmd(fmt.Sprintf("iptables -t filter -A FORWARD -i %s ! -o %s -j ACCEPT", interfaceName, interfaceName))
		t.execCmd(fmt.Sprintf("iptables -t filter -A FORWARD -i %s -o %s -j ACCEPT", interfaceName, interfaceName))
	}

	// set sing-box divert (对应 mihomo_divert)
	t.execCmd("iptables -t mangle -N sing_box_divert")
	t.execCmd("iptables -t mangle -F sing_box_divert")
	t.execCmd(fmt.Sprintf("iptables -t mangle -A sing_box_divert -j MARK --set-mark %s", PROXY_FWMARK))
	t.execCmd("iptables -t mangle -A sing_box_divert -j ACCEPT")

	// set pre routing (与 mihomo 完全一致)
	t.execCmd("iptables -t mangle -N sing_box_prerouting")
	t.execCmd("iptables -t mangle -F sing_box_prerouting")
	if t.dnsRedirect && t.dnsPort > 0 {
		t.execCmd("iptables -t mangle -A sing_box_prerouting -p udp --dport 53 -j ACCEPT")
		t.execCmd("iptables -t mangle -A sing_box_prerouting -p tcp --dport 53 -j ACCEPT")
	}
	t.execCmd("iptables -t mangle -A sing_box_prerouting -m addrtype --dst-type LOCAL -j RETURN")
	t.addLocalnetworkToChain("sing_box_prerouting")
	// [P-Box] IPSec 端口排除 - L2TP/IKEv2 VPN 隧道建立必需
	t.execCmd("iptables -t mangle -A sing_box_prerouting -p udp --dport 500 -j RETURN")  // IKE
	t.execCmd("iptables -t mangle -A sing_box_prerouting -p udp --dport 4500 -j RETURN") // NAT-T
	t.execCmd("iptables -t mangle -A sing_box_prerouting -p udp --dport 1701 -j RETURN") // L2TP
	t.execCmd("iptables -t mangle -A sing_box_prerouting -p esp -j RETURN")              // ESP
	t.execCmd("iptables -t mangle -A sing_box_prerouting -p tcp -m socket -j sing_box_divert")
	t.execCmd("iptables -t mangle -A sing_box_prerouting -p udp -m socket -j sing_box_divert")
	// 🔥 P-Box 修复: TPROXY 两条与 PREROUTING 跳转是「流量真的被劫持」的充要条件。
	// 缺少 xt_TPROXY / xt_socket 内核模块时它们会失败，而此前错误被吞掉，Setup 仍返回
	// nil、入站照常 Start —— 用户看到"已启动"，实际一个包都没被代理。
	if err := t.execCmdChecked(fmt.Sprintf("iptables -t mangle -A sing_box_prerouting -p tcp -j TPROXY --on-port %d --tproxy-mark %s/%s", tproxyPort, PROXY_FWMARK, PROXY_FWMARK)); err != nil {
		t.Cleanup()
		return fmt.Errorf("tproxy: add TCP TPROXY rule (xt_TPROXY kernel module missing?): %w", err)
	}
	if err := t.execCmdChecked(fmt.Sprintf("iptables -t mangle -A sing_box_prerouting -p udp -j TPROXY --on-port %d --tproxy-mark %s/%s", tproxyPort, PROXY_FWMARK, PROXY_FWMARK)); err != nil {
		t.Cleanup()
		return fmt.Errorf("tproxy: add UDP TPROXY rule (xt_TPROXY kernel module missing?): %w", err)
	}
	if err := t.execCmdChecked("iptables -t mangle -A PREROUTING -j sing_box_prerouting"); err != nil {
		t.Cleanup()
		return fmt.Errorf("tproxy: hook PREROUTING: %w", err)
	}

	if t.dnsRedirect && t.dnsPort > 0 {
		t.execCmd(fmt.Sprintf("iptables -t nat -I PREROUTING ! -d 127.0.0.0/8 -p tcp --dport 53 -j REDIRECT --to %d", dnsPort))
		t.execCmd(fmt.Sprintf("iptables -t nat -I PREROUTING ! -d 127.0.0.0/8 -p udp --dport 53 -j REDIRECT --to %d", dnsPort))
	}

	// set post routing (与 mihomo 完全一致)
	if interfaceName != "lo" {
		t.execCmd(fmt.Sprintf("iptables -t nat -A POSTROUTING -o %s -m addrtype ! --src-type LOCAL -j MASQUERADE", interfaceName))
	}

	// set output (与 mihomo 完全一致)
	t.execCmd("iptables -t mangle -N sing_box_output")
	t.execCmd("iptables -t mangle -F sing_box_output")
	t.execCmd(fmt.Sprintf("iptables -t mangle -A sing_box_output -m mark --mark %#x -j RETURN", t.routingMark))
	// 排除 nobody 用户 (UID 65534) - 允许 pbox-tcping/cfip 绕过 TProxy 直接测试节点延迟
	t.execCmd(fmt.Sprintf("iptables -t mangle -A sing_box_output -m owner --uid-owner %d -j RETURN", NOBODY_UID))
	if t.dnsRedirect && t.dnsPort > 0 {
		t.execCmd("iptables -t mangle -A sing_box_output -p udp -m multiport --dports 53,123,137 -j ACCEPT")
		t.execCmd("iptables -t mangle -A sing_box_output -p tcp --dport 53 -j ACCEPT")
	}
	t.execCmd("iptables -t mangle -A sing_box_output -m addrtype --dst-type LOCAL -j RETURN")
	t.execCmd("iptables -t mangle -A sing_box_output -m addrtype --dst-type BROADCAST -j RETURN")
	t.addLocalnetworkToChain("sing_box_output")
	// [P-Box] IPSec 端口排除 - L2TP/IKEv2 VPN 隧道建立必需
	// dport: 客户端发起连接; sport: 服务器响应客户端
	t.execCmd("iptables -t mangle -A sing_box_output -p udp --dport 500 -j RETURN")  // IKE
	t.execCmd("iptables -t mangle -A sing_box_output -p udp --dport 4500 -j RETURN") // NAT-T
	t.execCmd("iptables -t mangle -A sing_box_output -p udp --dport 1701 -j RETURN") // L2TP
	t.execCmd("iptables -t mangle -A sing_box_output -p udp --sport 500 -j RETURN")  // IKE response
	t.execCmd("iptables -t mangle -A sing_box_output -p udp --sport 4500 -j RETURN") // NAT-T response
	t.execCmd("iptables -t mangle -A sing_box_output -p udp --sport 1701 -j RETURN") // L2TP response
	t.execCmd("iptables -t mangle -A sing_box_output -p esp -j RETURN")              // ESP
	t.execCmd(fmt.Sprintf("iptables -t mangle -A sing_box_output -p tcp -j MARK --set-mark %s", PROXY_FWMARK))
	t.execCmd(fmt.Sprintf("iptables -t mangle -A sing_box_output -p udp -j MARK --set-mark %s", PROXY_FWMARK))
	// OUTPUT 链不限制出接口，捕获所有本机出站流量
	if err := t.execCmdChecked("iptables -t mangle -I OUTPUT -j sing_box_output"); err != nil {
		t.Cleanup()
		return fmt.Errorf("tproxy: hook OUTPUT: %w", err)
	}

	// set dns output (与 mihomo 完全一致)
	if t.dnsRedirect && t.dnsPort > 0 {
		t.execCmd("iptables -t nat -N sing_box_dns_output")
		t.execCmd("iptables -t nat -F sing_box_dns_output")
		t.execCmd(fmt.Sprintf("iptables -t nat -A sing_box_dns_output -m mark --mark %#x -j RETURN", t.routingMark))
		// 排除 nobody 用户 (UID 65534) - 允许 pbox-tcping/cfip 的 DNS 查询绕过重定向
		t.execCmd(fmt.Sprintf("iptables -t nat -A sing_box_dns_output -m owner --uid-owner %d -j RETURN", NOBODY_UID))
		t.execCmd(fmt.Sprintf("iptables -t nat -A sing_box_dns_output -p udp -j REDIRECT --to-ports %d", dnsPort))
		t.execCmd(fmt.Sprintf("iptables -t nat -A sing_box_dns_output -p tcp -j REDIRECT --to-ports %d", dnsPort))
		t.execCmd("iptables -t nat -I OUTPUT -p tcp --dport 53 -j sing_box_dns_output")
		t.execCmd("iptables -t nat -I OUTPUT -p udp --dport 53 -j sing_box_dns_output")
	}

	// ============================================================
	// [P-Box] IPv6 (ip6tables) 透明代理规则
	// 修复: 原 auto_iptables 仅生成 IPv4 规则，TProxy 模式下 IPv6 流量
	// 不被捕获 → 以真实 IP 直出泄漏。此处对称补全 IPv6 链路。
	// 注意: FakeIP IPv6 默认范围 fc00::/18，故 bypass 避开 fc00::/8，仅旁路
	//      真实私网 fd00::/8 + 链路本地 fe80::/10 + 组播 ff00::/8 + 回环 ::1。
	// ============================================================
	if _, err := exec.LookPath("ip6tables"); err == nil {
		if err := t.applyIPv6TProxy(interfaceName, tproxyPort, dnsPort); err != nil {
			t.cleanupIPv6Rules()
			t.logger.Warn("[IP6TABLES] IPv6 tproxy setup failed and was rolled back (IPv4 remains): ", err)
		} else {
			t.logger.Info("[IP6TABLES] setting ip6tables completed")
		}
	} else {
		t.logger.Warn("[IP6TABLES] ip6tables not found, IPv6 transparent proxy disabled (IPv6 traffic will bypass proxy)")
	}

	t.enabled = true
	t.logger.Info("[IPTABLES] setting iptables completed")
	return nil
}

func (t *TProxyIPTables) Cleanup() {
	// enabled 只在 Setup 成功末尾置位。Setup 中途失败也必须能回滚，
	// 否则策略路由或半截 mangle 规则会留下黑洞。
	if runtime.GOOS != "linux" || t.interfaceName == "" {
		return
	}

	t.logger.Warn("[IPTABLES] cleanup tproxy iptables")

	// 策略路由必须无条件清掉：Setup 可能在建链之前就失败，只靠下面的 divert 存在性检查会漏清。
	t.execCmd(fmt.Sprintf("ip -f inet rule del fwmark %s lookup %s", PROXY_FWMARK, PROXY_ROUTE_TABLE))
	t.execCmd(fmt.Sprintf("ip -f inet route del local default dev lo table %s", PROXY_ROUTE_TABLE))
	if t.hasIP6 {
		t.execCmd(fmt.Sprintf("ip -6 rule del fwmark %s lookup %s", PROXY_FWMARK, PROXY_ROUTE_TABLE))
		t.execCmd(fmt.Sprintf("ip -6 route del local ::/0 dev lo table %s", PROXY_ROUTE_TABLE))
	}

	// check if chain exists
	if _, err := t.execCmdWithOutput("iptables -t mangle -L sing_box_divert"); err != nil {
		t.cleanupIPv6Rules()
		t.enabled = false
		t.interfaceName = ""
		t.tproxyPort = 0
		t.dnsPort = 0
		return
	}

	// [P-Box] 清理NOTRACK规则
	t.execCmd(fmt.Sprintf("iptables -t raw -D OUTPUT -m owner --uid-owner %d -p tcp --syn -j CT --notrack", NOBODY_UID))

	// clean FORWARD
	if t.interfaceName != "lo" {
		t.execCmd(fmt.Sprintf("iptables -t filter -D FORWARD -i %s ! -o %s -j ACCEPT", t.interfaceName, t.interfaceName))
		t.execCmd(fmt.Sprintf("iptables -t filter -D FORWARD -i %s -o %s -j ACCEPT", t.interfaceName, t.interfaceName))
		t.execCmd(fmt.Sprintf("iptables -t filter -D FORWARD -o %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", t.interfaceName))
		t.execCmd(fmt.Sprintf("iptables -t filter -D FORWARD -o %s -j ACCEPT", t.interfaceName))
	}

	// clean PREROUTING（新旧两条都删：升级后第一次 Cleanup 才能清掉带 Docker 豁免的旧规则）
	if t.dnsRedirect && t.dnsPort > 0 {
		t.execCmd(fmt.Sprintf("iptables -t nat -D PREROUTING ! -s 172.17.0.0/16 ! -d 127.0.0.0/8 -p tcp --dport 53 -j REDIRECT --to %d", t.dnsPort))
		t.execCmd(fmt.Sprintf("iptables -t nat -D PREROUTING ! -s 172.17.0.0/16 ! -d 127.0.0.0/8 -p udp --dport 53 -j REDIRECT --to %d", t.dnsPort))
		t.execCmd(fmt.Sprintf("iptables -t nat -D PREROUTING ! -d 127.0.0.0/8 -p tcp --dport 53 -j REDIRECT --to %d", t.dnsPort))
		t.execCmd(fmt.Sprintf("iptables -t nat -D PREROUTING ! -d 127.0.0.0/8 -p udp --dport 53 -j REDIRECT --to %d", t.dnsPort))
	}
	t.execCmd("iptables -t mangle -D PREROUTING -j sing_box_prerouting")

	// clean POSTROUTING
	if t.interfaceName != "lo" {
		t.execCmd(fmt.Sprintf("iptables -t nat -D POSTROUTING -o %s -m addrtype ! --src-type LOCAL -j MASQUERADE", t.interfaceName))
	}

	// clean OUTPUT (与 Setup 一致，不指定接口)
	t.execCmd("iptables -t mangle -D OUTPUT -j sing_box_output")
	if t.dnsRedirect && t.dnsPort > 0 {
		t.execCmd("iptables -t nat -D OUTPUT -p tcp --dport 53 -j sing_box_dns_output")
		t.execCmd("iptables -t nat -D OUTPUT -p udp --dport 53 -j sing_box_dns_output")
	}

	// clean chains
	t.execCmd("iptables -t mangle -F sing_box_prerouting")
	t.execCmd("iptables -t mangle -X sing_box_prerouting")
	t.execCmd("iptables -t mangle -F sing_box_divert")
	t.execCmd("iptables -t mangle -X sing_box_divert")
	t.execCmd("iptables -t mangle -F sing_box_output")
	t.execCmd("iptables -t mangle -X sing_box_output")
	if t.dnsRedirect && t.dnsPort > 0 {
		t.execCmd("iptables -t nat -F sing_box_dns_output")
		t.execCmd("iptables -t nat -X sing_box_dns_output")
	}

	t.cleanupIPv6Rules()

	t.enabled = false
	t.interfaceName = ""
	t.tproxyPort = 0
	t.dnsPort = 0
}

func (t *TProxyIPTables) applyIPv6TProxy(interfaceName string, tproxyPort, dnsPort uint16) error {
	t.hasIP6 = true

	t.execCmd(fmt.Sprintf("ip6tables -t raw -A OUTPUT -m owner --uid-owner %d -p tcp --syn -j CT --notrack", NOBODY_UID))

	t.execCmd(fmt.Sprintf("ip -6 rule del fwmark %s lookup %s", PROXY_FWMARK, PROXY_ROUTE_TABLE))
	if err := t.execCmdChecked(fmt.Sprintf("ip -6 rule add fwmark %s lookup %s", PROXY_FWMARK, PROXY_ROUTE_TABLE)); err != nil {
		return fmt.Errorf("add IPv6 policy routing rule: %w", err)
	}
	t.execCmd(fmt.Sprintf("ip -6 route del local ::/0 dev lo table %s", PROXY_ROUTE_TABLE))
	if err := t.execCmdChecked(fmt.Sprintf("ip -6 route add local ::/0 dev lo table %s", PROXY_ROUTE_TABLE)); err != nil {
		return fmt.Errorf("add IPv6 local route: %w", err)
	}

	if interfaceName != "lo" {
		t.execCmd("sysctl -w net.ipv6.conf.all.forwarding=1")
		t.execCmd(fmt.Sprintf("ip6tables -t filter -A FORWARD -o %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", interfaceName))
		t.execCmd(fmt.Sprintf("ip6tables -t filter -A FORWARD -o %s -j ACCEPT", interfaceName))
		t.execCmd(fmt.Sprintf("ip6tables -t filter -A FORWARD -i %s ! -o %s -j ACCEPT", interfaceName, interfaceName))
		t.execCmd(fmt.Sprintf("ip6tables -t filter -A FORWARD -i %s -o %s -j ACCEPT", interfaceName, interfaceName))
	}

	t.execCmd("ip6tables -t mangle -N sing_box_divert")
	t.execCmd("ip6tables -t mangle -F sing_box_divert")
	t.execCmd(fmt.Sprintf("ip6tables -t mangle -A sing_box_divert -j MARK --set-mark %s", PROXY_FWMARK))
	t.execCmd("ip6tables -t mangle -A sing_box_divert -j ACCEPT")

	t.execCmd("ip6tables -t mangle -N sing_box_prerouting")
	t.execCmd("ip6tables -t mangle -F sing_box_prerouting")
	if t.dnsRedirect && t.dnsPort > 0 {
		t.execCmd("ip6tables -t mangle -A sing_box_prerouting -p udp --dport 53 -j ACCEPT")
		t.execCmd("ip6tables -t mangle -A sing_box_prerouting -p tcp --dport 53 -j ACCEPT")
	}
	t.execCmd("ip6tables -t mangle -A sing_box_prerouting -m addrtype --dst-type LOCAL -j RETURN")
	t.addLocalnetworkToChain6("sing_box_prerouting")
	t.execCmd("ip6tables -t mangle -A sing_box_prerouting -p udp --dport 500 -j RETURN")
	t.execCmd("ip6tables -t mangle -A sing_box_prerouting -p udp --dport 4500 -j RETURN")
	t.execCmd("ip6tables -t mangle -A sing_box_prerouting -p udp --dport 1701 -j RETURN")
	t.execCmd("ip6tables -t mangle -A sing_box_prerouting -p esp -j RETURN")
	t.execCmd("ip6tables -t mangle -A sing_box_prerouting -p tcp -m socket -j sing_box_divert")
	t.execCmd("ip6tables -t mangle -A sing_box_prerouting -p udp -m socket -j sing_box_divert")
	if err := t.execCmdChecked(fmt.Sprintf("ip6tables -t mangle -A sing_box_prerouting -p tcp -j TPROXY --on-port %d --tproxy-mark %s/%s", tproxyPort, PROXY_FWMARK, PROXY_FWMARK)); err != nil {
		return fmt.Errorf("add IPv6 TCP TPROXY rule (xt_TPROXY kernel module missing?): %w", err)
	}
	if err := t.execCmdChecked(fmt.Sprintf("ip6tables -t mangle -A sing_box_prerouting -p udp -j TPROXY --on-port %d --tproxy-mark %s/%s", tproxyPort, PROXY_FWMARK, PROXY_FWMARK)); err != nil {
		return fmt.Errorf("add IPv6 UDP TPROXY rule (xt_TPROXY kernel module missing?): %w", err)
	}
	if err := t.execCmdChecked("ip6tables -t mangle -A PREROUTING -j sing_box_prerouting"); err != nil {
		return fmt.Errorf("hook IPv6 PREROUTING: %w", err)
	}

	if t.dnsRedirect && t.dnsPort > 0 {
		t.execCmd(fmt.Sprintf("ip6tables -t nat -I PREROUTING ! -d ::1/128 -p tcp --dport 53 -j REDIRECT --to %d", dnsPort))
		t.execCmd(fmt.Sprintf("ip6tables -t nat -I PREROUTING ! -d ::1/128 -p udp --dport 53 -j REDIRECT --to %d", dnsPort))
	}

	t.execCmd("ip6tables -t mangle -N sing_box_output")
	t.execCmd("ip6tables -t mangle -F sing_box_output")
	t.execCmd(fmt.Sprintf("ip6tables -t mangle -A sing_box_output -m mark --mark %#x -j RETURN", t.routingMark))
	t.execCmd(fmt.Sprintf("ip6tables -t mangle -A sing_box_output -m owner --uid-owner %d -j RETURN", NOBODY_UID))
	if t.dnsRedirect && t.dnsPort > 0 {
		t.execCmd("ip6tables -t mangle -A sing_box_output -p udp -m multiport --dports 53,123,137 -j ACCEPT")
		t.execCmd("ip6tables -t mangle -A sing_box_output -p tcp --dport 53 -j ACCEPT")
	}
	t.execCmd("ip6tables -t mangle -A sing_box_output -m addrtype --dst-type LOCAL -j RETURN")
	t.addLocalnetworkToChain6("sing_box_output")
	t.execCmd("ip6tables -t mangle -A sing_box_output -p udp --dport 500 -j RETURN")
	t.execCmd("ip6tables -t mangle -A sing_box_output -p udp --dport 4500 -j RETURN")
	t.execCmd("ip6tables -t mangle -A sing_box_output -p udp --dport 1701 -j RETURN")
	t.execCmd("ip6tables -t mangle -A sing_box_output -p udp --sport 500 -j RETURN")
	t.execCmd("ip6tables -t mangle -A sing_box_output -p udp --sport 4500 -j RETURN")
	t.execCmd("ip6tables -t mangle -A sing_box_output -p udp --sport 1701 -j RETURN")
	t.execCmd("ip6tables -t mangle -A sing_box_output -p esp -j RETURN")
	t.execCmd(fmt.Sprintf("ip6tables -t mangle -A sing_box_output -p tcp -j MARK --set-mark %s", PROXY_FWMARK))
	t.execCmd(fmt.Sprintf("ip6tables -t mangle -A sing_box_output -p udp -j MARK --set-mark %s", PROXY_FWMARK))
	if err := t.execCmdChecked("ip6tables -t mangle -I OUTPUT -j sing_box_output"); err != nil {
		return fmt.Errorf("hook IPv6 OUTPUT: %w", err)
	}

	if t.dnsRedirect && t.dnsPort > 0 {
		t.execCmd("ip6tables -t nat -N sing_box_dns_output")
		t.execCmd("ip6tables -t nat -F sing_box_dns_output")
		t.execCmd(fmt.Sprintf("ip6tables -t nat -A sing_box_dns_output -m mark --mark %#x -j RETURN", t.routingMark))
		t.execCmd(fmt.Sprintf("ip6tables -t nat -A sing_box_dns_output -m owner --uid-owner %d -j RETURN", NOBODY_UID))
		t.execCmd(fmt.Sprintf("ip6tables -t nat -A sing_box_dns_output -p udp -j REDIRECT --to-ports %d", dnsPort))
		t.execCmd(fmt.Sprintf("ip6tables -t nat -A sing_box_dns_output -p tcp -j REDIRECT --to-ports %d", dnsPort))
		t.execCmd("ip6tables -t nat -I OUTPUT -p tcp --dport 53 -j sing_box_dns_output")
		t.execCmd("ip6tables -t nat -I OUTPUT -p udp --dport 53 -j sing_box_dns_output")
	}
	return nil
}

func (t *TProxyIPTables) cleanupIPv6Rules() {
	if !t.hasIP6 {
		return
	}
	t.execCmd(fmt.Sprintf("ip6tables -t raw -D OUTPUT -m owner --uid-owner %d -p tcp --syn -j CT --notrack", NOBODY_UID))
	t.execCmd(fmt.Sprintf("ip -6 rule del fwmark %s lookup %s", PROXY_FWMARK, PROXY_ROUTE_TABLE))
	t.execCmd(fmt.Sprintf("ip -6 route del local ::/0 dev lo table %s", PROXY_ROUTE_TABLE))
	if t.interfaceName != "" && t.interfaceName != "lo" {
		t.execCmd(fmt.Sprintf("ip6tables -t filter -D FORWARD -i %s ! -o %s -j ACCEPT", t.interfaceName, t.interfaceName))
		t.execCmd(fmt.Sprintf("ip6tables -t filter -D FORWARD -i %s -o %s -j ACCEPT", t.interfaceName, t.interfaceName))
		t.execCmd(fmt.Sprintf("ip6tables -t filter -D FORWARD -o %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", t.interfaceName))
		t.execCmd(fmt.Sprintf("ip6tables -t filter -D FORWARD -o %s -j ACCEPT", t.interfaceName))
	}
	if t.dnsRedirect && t.dnsPort > 0 {
		t.execCmd(fmt.Sprintf("ip6tables -t nat -D PREROUTING ! -d ::1/128 -p tcp --dport 53 -j REDIRECT --to %d", t.dnsPort))
		t.execCmd(fmt.Sprintf("ip6tables -t nat -D PREROUTING ! -d ::1/128 -p udp --dport 53 -j REDIRECT --to %d", t.dnsPort))
	}
	t.execCmd("ip6tables -t mangle -D PREROUTING -j sing_box_prerouting")
	t.execCmd("ip6tables -t mangle -D OUTPUT -j sing_box_output")
	if t.dnsRedirect && t.dnsPort > 0 {
		t.execCmd("ip6tables -t nat -D OUTPUT -p tcp --dport 53 -j sing_box_dns_output")
		t.execCmd("ip6tables -t nat -D OUTPUT -p udp --dport 53 -j sing_box_dns_output")
	}
	t.execCmd("ip6tables -t mangle -F sing_box_prerouting")
	t.execCmd("ip6tables -t mangle -X sing_box_prerouting")
	t.execCmd("ip6tables -t mangle -F sing_box_divert")
	t.execCmd("ip6tables -t mangle -X sing_box_divert")
	t.execCmd("ip6tables -t mangle -F sing_box_output")
	t.execCmd("ip6tables -t mangle -X sing_box_output")
	if t.dnsRedirect && t.dnsPort > 0 {
		t.execCmd("ip6tables -t nat -F sing_box_dns_output")
		t.execCmd("ip6tables -t nat -X sing_box_dns_output")
	}
	t.hasIP6 = false
}

func (t *TProxyIPTables) addLocalnetworkToChain(chain string) {
	// add user bypass networks first (same as mihomo) —— 仅处理 IPv4，IPv6 由 addLocalnetworkToChain6 处理
	for _, network := range t.bypass {
		_, ipNet, err := net.ParseCIDR(network)
		if err != nil {
			t.logger.Warn("[IPTABLES] invalid bypass network: ", network, " error: ", err)
			continue
		}
		if ipNet.IP.To4() == nil {
			continue // 跳过 IPv6，交给 ip6tables 路径，避免喂给 iptables 失败
		}
		t.execCmd(fmt.Sprintf("iptables -t mangle -A %s -d %s -j RETURN", chain, network))
	}

	// default bypass networks (与 mihomo 完全一致)
	localNetworks := []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.88.99.0/24",
		"192.168.0.0/16",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"255.255.255.255/32",
	}

	// add default local networks
	for _, network := range localNetworks {
		t.execCmd(fmt.Sprintf("iptables -t mangle -A %s -d %s -j RETURN", chain, network))
	}
}

// addLocalnetworkToChain6 [P-Box] 为 IPv6(ip6tables) 链添加旁路网段。
// 关键: 避开 FakeIP IPv6 范围(默认 fc00::/18，位于 fc00::/8)，只旁路真实私网/保留地址，
// 否则 fakeip 流量会被直连放行 → fakeip 失效、IPv6 分流错乱。
func (t *TProxyIPTables) addLocalnetworkToChain6(chain string) {
	// add user bypass networks (仅 IPv6)
	for _, network := range t.bypass {
		_, ipNet, err := net.ParseCIDR(network)
		if err != nil {
			continue
		}
		if ipNet.IP.To4() != nil {
			continue // 跳过 IPv4，由 addLocalnetworkToChain 处理
		}
		t.execCmd(fmt.Sprintf("ip6tables -t mangle -A %s -d %s -j RETURN", chain, network))
	}

	// default IPv6 reserved/private networks —— 不含 fc00::/8，避免覆盖 FakeIP 默认范围 fc00::/18
	localNetworks6 := []string{
		"::1/128",   // Loopback (RFC 4291)
		"fd00::/8",  // Unique Local Address (RFC 4193) —— 真实内网；fakeip 的 fc00::/18 不在此段
		"fe80::/10", // Link-Local Unicast (RFC 4291)
		"ff00::/8",  // Multicast (RFC 4291)
	}
	for _, network := range localNetworks6 {
		t.execCmd(fmt.Sprintf("ip6tables -t mangle -A %s -d %s -j RETURN", chain, network))
	}
}

// buildArgs 拆分命令行，并为 iptables/ip6tables 自动补上 `-w 5`。
// 没有 -w 时，只要有别的进程（Docker、firewalld、另一份 P-Box）正持有 xtables 锁，
// 命令就会立刻失败退出，规则半途而废。
func buildArgs(command string) []string {
	args := strings.Fields(command)
	if len(args) == 0 {
		return nil
	}
	switch args[0] {
	case "iptables", "ip6tables":
		return append([]string{args[0], "-w", "5"}, args[1:]...)
	}
	return args
}

// execCmd 执行一条尽力而为的命令：失败不会中断整个 Setup（例如 `-N` 建链时链已存在、
// `-F` 清空时链不存在，这些都是预期内的失败），但必须留下痕迹。
//
// 🔥 P-Box 修复(静默半配置): 此前是 `_ = cmd.Run()` 且只在 Debug 级打印命令本身。
// 于是「缺少 TPROXY/xt_socket 内核模块」「xtables 锁被占」「ip rule 添加失败」这类
// 致命问题全部无声无息，Setup 照样返回 nil、入站照常 Start，实际却没有任何流量被劫持
// （或更糟：路由表规则生效而 mangle 链没建起来，被打标的流量直接进黑洞，主机失联）。
func (t *TProxyIPTables) execCmd(command string) {
	t.logger.Debug("[IPTABLES] ", command)
	args := buildArgs(command)
	if len(args) == 0 {
		return
	}
	cmd := exec.Command(args[0], args[1:]...)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.logger.Warn("[IPTABLES] command failed: ", command, ": ", err, ": ", strings.TrimSpace(string(output)))
	}
}

// execCmdChecked 执行关键命令，失败即返回错误，供 Setup 中止并回滚。
func (t *TProxyIPTables) execCmdChecked(command string) error {
	t.logger.Debug("[IPTABLES] ", command)
	args := buildArgs(command)
	if len(args) == 0 {
		return fmt.Errorf("empty command")
	}
	cmd := exec.Command(args[0], args[1:]...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", command, err, strings.TrimSpace(string(output)))
	}
	return nil
}

func (t *TProxyIPTables) execCmdWithOutput(command string) (string, error) {
	args := buildArgs(command)
	if len(args) == 0 {
		return "", fmt.Errorf("empty command")
	}
	cmd := exec.Command(args[0], args[1:]...)
	output, err := cmd.CombinedOutput()
	return string(output), err
}
