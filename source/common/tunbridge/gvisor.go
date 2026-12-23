//go:build with_gvisor && (windows || darwin)

package tunbridge

import (
	"context"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	ch "github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	tun "github.com/sagernet/sing-tun"
)

func (d *Device) WritePacket(pkt *stack.PacketBuffer) (int, error) {
	select {
	case <-d.ready:
	case <-d.wire.done:
		return 0, invalid
	}
	n := pkt.Size()
	if n < 20 || n > MaxIP {
		return 0, invalid
	}
	p := make([]byte, 0, n)
	for _, s := range pkt.AsSlices() {
		p = append(p, s...)
	}
	if !validIP(p) {
		return 0, invalid
	}
	if err := d.wire.send(p); err != nil {
		return 0, err
	}
	return len(p), nil
}
func (d *Device) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	ep := ch.New(128, MaxIP, "")
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		defer cancel()
		for {
			buf := make([]byte, tun.PacketOffset+MaxIP)
			n, e := d.Read(buf)
			if e != nil {
				return
			}
			p := buf[tun.PacketOffset:n]
			proto := header.IPv4ProtocolNumber
			if p[0]>>4 == 6 {
				proto = header.IPv6ProtocolNumber
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
			ep.InjectInbound(proto, pkt)
			pkt.DecRef()
		}
	}()
	go func() {
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			_, err := d.WritePacket(pkt)
			pkt.DecRef()
			if err != nil {
				d.Close()
				return
			}
		}
	}()
	return ep, stack.NICOptions{}, nil
}
