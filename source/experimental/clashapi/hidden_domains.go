package clashapi

import "strings"

// 🔥 P-Box: 隐藏域名列表，这些域名不会出现在 DNS 缓存、连接列表、日志等 API 中
var pboxHiddenDomains = []string{
	"p-box.online",
	"baipiao.eu.org",
	"www.baipiao.eu.org",
}

// isHiddenDomain 检查域名是否应该隐藏（精确匹配或子域名匹配）
func isHiddenDomain(domain string) bool {
	if domain == "" {
		return false
	}
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	for _, hidden := range pboxHiddenDomains {
		if d == hidden || strings.HasSuffix(d, "."+hidden) {
			return true
		}
	}
	return false
}
