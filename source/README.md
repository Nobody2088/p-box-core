# P-BOX Core (independent fork)

The universal proxy platform.

[![Packaging status](https://repology.org/badge/vertical-allrepos/sing-box.svg)](https://repology.org/project/sing-box/versions)

## Documentation

https://sing-box.sagernet.org

---

## 🆕 Extended Features (本仓库新增)

### 1. TProxy 自动防火墙规则 (auto_iptables)

在 Linux 系统上，TProxy 入站自动创建和清理 iptables 规则，无需手动配置。

**配置示例:**
```json
{
  "inbounds": [
    {
      "type": "tproxy",
      "tag": "tproxy-in",
      "listen": "::",
      "listen_port": 7893,
      "auto_iptables": true,
      "interface_name": "eth0",
      "bypass": [
        "192.168.0.0/16",
        "10.0.0.0/8"
      ],
      "dns_redirect": true,
      "dns_port": 5353,
      "routing_mark": 720
    }
  ]
}
```

**配置说明:**

| 字段 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `auto_iptables` | bool | 否 | 启用自动 iptables 规则管理 |
| `interface_name` | string | 是* | 入站网卡名称 (启用 auto_iptables 时必填) |
| `bypass` | []string | 否 | 绕过代理的网段列表 |
| `dns_redirect` | bool | 否 | 是否重定向 DNS 流量 |
| `dns_port` | uint16 | 否 | DNS 监听端口 (默认 53) |
| `routing_mark` | uint32 | 否 | fwmark 标记 (默认 0x2d0 = 720) |

**默认绕过网段:**
- `127.0.0.0/8` - 本地回环
- `10.0.0.0/8` - 私有网络
- `172.16.0.0/12` - 私有网络  
- `192.168.0.0/16` - 私有网络
- `198.18.0.0/15` - Fake-IP 网段
- `224.0.0.0/4` - 组播
- `255.255.255.255/32` - 广播

**自动创建的规则:**
- 路由表 `0x2d0` 和策略路由
- iptables 链: `sing_box_divert`, `sing_box_prerouting`, `sing_box_output`
- TPROXY 规则重定向 TCP/UDP 流量
- DNS 重定向规则 (可选)

**注意事项:**
1. 需要 root 权限运行
2. 仅支持 Linux 系统
3. 程序退出时自动清理所有规则

### 2. DNS 统计 API

**API 端点:** `GET /dns/stats`

```bash
curl http://127.0.0.1:9090/dns/stats
```

**响应:**
```json
{
  "totalQueries": 1234,
  "successQueries": 1200,
  "cachedQueries": 800,
  "successRate": 97.25,
  "hitRate": 64.83
}
```

### 3. 流量分类统计 API

**API 端点:** `GET /traffic-classification`

```bash
curl http://127.0.0.1:9090/traffic-classification
```

**响应:**
```json
{
  "direct": { "upload": 102400, "download": 204800 },
  "proxy": { "upload": 51200, "download": 102400 }
}
```

### 4. 快速构建

```bash
# 编译指定平台
./build_release.sh linux-amd64
./build_release.sh linux-arm64 darwin-arm64

# 编译所有平台
./build_release.sh

# 指定版本号
./build_release.sh -v 1.12.13 linux-amd64
```

### 5. 官方同步脚本

同步官方最新版本，自动保留魔改功能：

```bash
# 同步到最新稳定版
./sync_upstream.sh

# 同步到指定版本
./sync_upstream.sh v1.12.13

# 同步到 main 分支
./sync_upstream.sh main
```

---

## License

```
Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <http://www.gnu.org/licenses/>.

In addition, no derivative work may use the name or imply association
with this application without prior consent.
```