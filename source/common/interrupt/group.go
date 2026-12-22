package interrupt

import (
	"io"
	"net"
	"sync"

	"github.com/sagernet/sing/common/x/list"
)

type Group struct {
	access      sync.Mutex
	connections list.List[*groupConnItem]
}

type groupConnItem struct {
	conn        io.Closer
	isExternal  bool
	isProtected bool // 🔥 P-Box 魔改: 保护连接（如 DNS 连接），切换时不中断
}

func NewGroup() *Group {
	return &Group{}
}

func (g *Group) Add(closer io.Closer, isExternal bool) (remove func()) {
	g.access.Lock()
	defer g.access.Unlock()
	element := g.connections.PushBack(&groupConnItem{conn: closer, isExternal: isExternal})
	return func() {
		g.access.Lock()
		defer g.access.Unlock()
		g.connections.Remove(element)
	}
}

func (g *Group) NewConn(conn net.Conn, isExternal bool) net.Conn {
	g.access.Lock()
	defer g.access.Unlock()
	item := g.connections.PushBack(&groupConnItem{conn: conn, isExternal: isExternal, isProtected: false})
	return &Conn{Conn: conn, group: g, element: item}
}

func (g *Group) NewPacketConn(conn net.PacketConn, isExternal bool) net.PacketConn {
	g.access.Lock()
	defer g.access.Unlock()
	item := g.connections.PushBack(&groupConnItem{conn: conn, isExternal: isExternal, isProtected: false})
	return newPacketConn(g, conn, item)
}

// 🔥 P-Box 魔改: 创建受保护的连接，Failover 切换时不会被中断
func (g *Group) NewProtectedConn(conn net.Conn, isExternal bool) net.Conn {
	g.access.Lock()
	defer g.access.Unlock()
	item := g.connections.PushBack(&groupConnItem{conn: conn, isExternal: isExternal, isProtected: true})
	return &Conn{Conn: conn, group: g, element: item}
}

// 🔥 P-Box 魔改: 创建受保护的 PacketConn，Failover 切换时不会被中断
func (g *Group) NewProtectedPacketConn(conn net.PacketConn, isExternal bool) net.PacketConn {
	g.access.Lock()
	defer g.access.Unlock()
	item := g.connections.PushBack(&groupConnItem{conn: conn, isExternal: isExternal, isProtected: true})
	return newPacketConn(g, conn, item)
}

func (g *Group) Interrupt(interruptExternalConnections bool) {
	g.access.Lock()
	var closers []io.Closer
	for element := g.connections.Front(); element != nil; {
		nextElement := element.Next()
		if !element.Value.isProtected && (!element.Value.isExternal || interruptExternalConnections) {
			closers = append(closers, element.Value.conn)
			g.connections.Remove(element)
		}
		element = nextElement
	}
	g.access.Unlock()
	for _, closer := range closers {
		func() { defer func() { recover() }(); closer.Close() }()
	}
}
