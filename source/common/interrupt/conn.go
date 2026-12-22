package interrupt

import (
	"net"
	"sync"

	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
)

type Conn struct {
	net.Conn
	group     *Group
	element   *list.Element[*groupConnItem]
	closeOnce sync.Once // P-Box 魔改: 防止连接多次关闭
}

func (c *Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		// 🔥 P-Box 修复: 防御性 nil 检查
		if c.group != nil && c.element != nil {
			c.group.access.Lock()
			c.group.connections.Remove(c.element)
			c.group.access.Unlock()
		}
		err = c.Conn.Close()
	})
	return err
}

func (c *Conn) ReaderReplaceable() bool {
	return true
}

func (c *Conn) WriterReplaceable() bool {
	return true
}

func (c *Conn) Upstream() any {
	return c.Conn
}

type PacketConn struct {
	N.NetPacketConn
	group     *Group
	element   *list.Element[*groupConnItem]
	closeOnce sync.Once // P-Box 魔改: 防止连接多次关闭
}

func newPacketConn(group *Group, conn net.PacketConn, element *list.Element[*groupConnItem]) *PacketConn {
	return &PacketConn{NetPacketConn: bufio.NewPacketConn(conn), group: group, element: element}
}

func (c *PacketConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		// 🔥 P-Box 修复: 防御性 nil 检查
		if c.group != nil && c.element != nil {
			c.group.access.Lock()
			c.group.connections.Remove(c.element)
			c.group.access.Unlock()
		}
		err = c.NetPacketConn.Close()
	})
	return err
}

func (c *PacketConn) ReaderReplaceable() bool {
	return true
}

func (c *PacketConn) WriterReplaceable() bool {
	return true
}

func (c *PacketConn) Upstream() any {
	return c.NetPacketConn
}
