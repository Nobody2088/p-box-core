package starpass

// 🔥 P-Box: StarPass 连接封装 (协议头发送 + 响应解析 + UDP/TCP 包装)
// 从 outbound.go 拆分，保持单文件 ≤600 行

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"

	M "github.com/sagernet/sing/common/metadata"
)

// parseUUID 解析 UUID 字符串
func parseUUID(s string) ([16]byte, error) {
	var uuid [16]byte
	if len(s) != 36 {
		return uuid, fmt.Errorf("invalid UUID length: %d", len(s))
	}
	// 格式: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
	// 移除所有破折号
	hex := s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:36]
	if len(hex) != 32 {
		return uuid, fmt.Errorf("invalid UUID format: %s", s)
	}
	// 解析十六进制
	for i := 0; i < 16; i++ {
		var b byte
		_, err := fmt.Sscanf(hex[i*2:i*2+2], "%02x", &b)
		if err != nil {
			return uuid, fmt.Errorf("invalid UUID format: %s", s)
		}
		uuid[i] = b
	}
	return uuid, nil
}

// udpConn UDP 连接包装
type udpConn struct {
	net.Conn
	destination M.Socksaddr
	mu          sync.Mutex
}

func (c *udpConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, err = c.Conn.Read(p)
	if c.destination.IsValid() {
		return n, c.destination.UDPAddr(), err
	}
	return n, nil, err
}

func (c *udpConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	return c.Conn.Write(p)
}

// starpassConn wraps connection to send protocol header lazily
type starpassConn struct {
	net.Conn
	uuid            [16]byte
	destination     M.Socksaddr
	headerSent      bool
	responseParsed  bool
	mu              sync.Mutex
	zkSecret        []byte     // ZKAuth 密钥
	responseCond    *sync.Cond // 用于等待响应解析完成
	parsingResponse bool       // 正在解析响应中
	flow            string     // 流控模式 (turbo/vision/star-vision)
}

func (c *starpassConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if !c.headerSent {
		// 首次写入时发送协议头
		if err := c.sendHeader(); err != nil {
			c.mu.Unlock()
			return 0, err
		}
		c.headerSent = true
	}
	// 必须等待服务器响应后才能发送数据
	// 否则服务端还在等待响应阶段，会把应用数据当作协议数据解析
	if !c.responseParsed {
		if c.parsingResponse {
			// 另一个 goroutine 正在解析，等待完成
			for c.parsingResponse {
				c.responseCond.Wait()
			}
			c.mu.Unlock()
		} else {
			// 由当前 goroutine 解析响应
			c.parsingResponse = true
			c.mu.Unlock()
			err := c.parseResponse()
			c.mu.Lock()
			c.parsingResponse = false
			c.responseParsed = (err == nil)
			c.responseCond.Broadcast()
			c.mu.Unlock()
			if err != nil {
				return 0, err
			}
		}
	} else {
		c.mu.Unlock()
	}
	return c.Conn.Write(b)
}

func (c *starpassConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	// 首次读取时确保已发送头部
	if !c.headerSent {
		if err := c.sendHeader(); err != nil {
			c.mu.Unlock()
			return 0, err
		}
		c.headerSent = true
	}
	// 解析服务器响应（仅一次）
	if !c.responseParsed {
		if c.parsingResponse {
			// 另一个 goroutine 正在解析，等待完成
			for c.parsingResponse {
				c.responseCond.Wait()
			}
			c.mu.Unlock()
		} else {
			// 由当前 goroutine 解析响应
			c.parsingResponse = true
			c.mu.Unlock()
			err := c.parseResponse()
			c.mu.Lock()
			c.parsingResponse = false
			c.responseParsed = (err == nil)
			c.responseCond.Broadcast()
			c.mu.Unlock()
			if err != nil {
				return 0, err
			}
		}
	} else {
		c.mu.Unlock()
	}
	return c.Conn.Read(b)
}

func (c *starpassConn) sendHeader() error {
	// 版本
	if _, err := c.Conn.Write([]byte{Version}); err != nil {
		return err
	}

	// UUID
	if _, err := c.Conn.Write(c.uuid[:]); err != nil {
		return err
	}

	// Addons - 包含 flow 模式和 ZKAuth 数据
	var addons []byte

	// 添加 flow 模式到 Addons
	if c.flow != "" {
		addons = append(addons, []byte(c.flow)...)
	}

	// 添加 ZKAuth 数据
	if len(c.zkSecret) > 0 {
		zkAddons := BuildZKAuthAddons(c.uuid, c.zkSecret)
		if len(addons) > 0 {
			addons = append(addons, ':')
			addons = append(addons, zkAddons...)
		} else {
			addons = zkAddons
		}
	}

	// 写入 Addons
	if _, err := c.Conn.Write([]byte{byte(len(addons))}); err != nil {
		return err
	}
	if len(addons) > 0 {
		if _, err := c.Conn.Write(addons); err != nil {
			return err
		}
	}

	// 命令
	if _, err := c.Conn.Write([]byte{CmdTCP}); err != nil {
		return err
	}

	// 端口
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, c.destination.Port)
	if _, err := c.Conn.Write(portBytes); err != nil {
		return err
	}

	// 地址
	if c.destination.IsFqdn() {
		domain := c.destination.Fqdn
		if _, err := c.Conn.Write([]byte{AddrTypeDomain, byte(len(domain))}); err != nil {
			return err
		}
		if _, err := c.Conn.Write([]byte(domain)); err != nil {
			return err
		}
	} else if !c.destination.Addr.IsValid() {
		return fmt.Errorf("invalid destination address")
	} else if c.destination.Addr.Is4() {
		if _, err := c.Conn.Write([]byte{AddrTypeIPv4}); err != nil {
			return err
		}
		if _, err := c.Conn.Write(c.destination.Addr.AsSlice()); err != nil {
			return err
		}
	} else {
		if _, err := c.Conn.Write([]byte{AddrTypeIPv6}); err != nil {
			return err
		}
		if _, err := c.Conn.Write(c.destination.Addr.AsSlice()); err != nil {
			return err
		}
	}

	return nil
}

func (c *starpassConn) parseResponse() error {
	// 版本
	version := make([]byte, 1)
	if _, err := io.ReadFull(c.Conn, version); err != nil {
		return err
	}
	if version[0] != Version {
		return fmt.Errorf("version mismatch: %d", version[0])
	}

	// Addons 长度
	addonsLen := make([]byte, 1)
	if _, err := io.ReadFull(c.Conn, addonsLen); err != nil {
		return err
	}

	// 跳过 Addons
	if addonsLen[0] > 0 {
		addons := make([]byte, addonsLen[0])
		if _, err := io.ReadFull(c.Conn, addons); err != nil {
			return err
		}
	}

	return nil
}
