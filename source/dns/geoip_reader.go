package dns

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/sagernet/sing/common/logger"

	"github.com/oschwald/maxminddb-golang"
)

// P-Box 魔改: MaxMind GeoLite2-Country 查询器，供 DNS 污染检测判断应答 IP 的归属国。
//
// 为什么要自己写：核心自带的 common/geoip.Reader 只认 `sing-geoip` 格式的数据库
// （`database.Metadata.DatabaseType != "sing-geoip"` 直接报错），而 P-Box 随包分发的是
// 标准 MaxMind GeoLite2-Country（`country.mmdb`）。上游 legacy geoip 又已在 sing-box 1.12
// 移除，没有现成的注入点 —— 于是 fallbackFilter 的 geoIPLookup 长期只能传 nil，
// 「GeoIP 污染检测」开关从 1.13 时期起就从未真正生效过。这里补上这块能力。
type geoIPReader struct {
	reader *maxminddb.Reader

	// mmdb 查询本身并发安全，这里的锁只保护 Close 与查询之间的竞争。
	closeOnce sync.Once
}

// geoLite2CountryRecord 只取判定归属国所需的最小字段。
// registered_country 作为兜底：部分 IP（尤其 anycast）只有注册国而无地理国。
type geoLite2CountryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	RegisteredCountry struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"registered_country"`
}

// openGeoIPReader 打开 GeoLite2-Country 数据库。path 为空时按常见位置依次探测。
func openGeoIPReader(path string, workingDir string, logger logger.ContextLogger) *geoIPReader {
	for _, candidate := range geoIPCandidatePaths(path, workingDir) {
		if candidate == "" {
			continue
		}
		if _, err := os.Stat(candidate); err != nil {
			continue
		}
		database, err := maxminddb.Open(candidate)
		if err != nil {
			if logger != nil {
				logger.Warn("open geoip database ", candidate, ": ", err)
			}
			continue
		}
		// 只接受 Country 类库；ASN 库字段结构不同，查了也只会得到空值。
		if !strings.Contains(strings.ToLower(database.Metadata.DatabaseType), "country") {
			database.Close()
			if logger != nil {
				logger.Warn("geoip database ", candidate, " has unexpected type ", database.Metadata.DatabaseType, ", expected a GeoLite2-Country style database")
			}
			continue
		}
		if logger != nil {
			logger.Info("DNS geoip database loaded: ", candidate, " (", database.Metadata.DatabaseType, ")")
		}
		return &geoIPReader{reader: database}
	}
	if logger != nil {
		logger.Warn("no usable geoip database found; DNS geoip pollution detection stays disabled")
	}
	return nil
}

// geoIPCandidatePaths 生成候选路径：显式配置优先，其次是工作目录下的常见文件名。
func geoIPCandidatePaths(path string, workingDir string) []string {
	if path != "" {
		if filepath.IsAbs(path) {
			return []string{path}
		}
		return []string{filepath.Join(workingDir, path), path}
	}
	names := []string{"country.mmdb", "geoip.mmdb", "GeoLite2-Country.mmdb"}
	candidates := make([]string, 0, len(names)*2)
	for _, name := range names {
		if workingDir != "" {
			candidates = append(candidates, filepath.Join(workingDir, name))
		}
		candidates = append(candidates, name)
	}
	return candidates
}

// Lookup 返回 IP 的两位国家代码（大写）；查不到返回空串，调用方据此跳过判定。
func (r *geoIPReader) Lookup(addr netip.Addr) string {
	if r == nil || r.reader == nil || !addr.IsValid() {
		return ""
	}
	var record geoLite2CountryRecord
	if err := r.reader.Lookup(addr.AsSlice(), &record); err != nil {
		return ""
	}
	if record.Country.ISOCode != "" {
		return strings.ToUpper(record.Country.ISOCode)
	}
	return strings.ToUpper(record.RegisteredCountry.ISOCode)
}

func (r *geoIPReader) Close() {
	if r == nil || r.reader == nil {
		return
	}
	r.closeOnce.Do(func() {
		_ = r.reader.Close()
	})
}
