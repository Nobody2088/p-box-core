//go:build windows || darwin

package tunbridge

import (
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"net"
	"net/netip"
	"os"
	"runtime"
	"time"
)

func Run(token string, pid int) error {
	if !Valid(token) || pid < 2 || !elevated() {
		return invalid
	}
	c, err := dial(token)
	if err != nil {
		return err
	}
	defer c.Close()
	if !peer(c, pid) {
		return invalid
	}
	wire := link(c)
	defer wire.Close()
	log := logger.NOP()
	network, err := tun.NewNetworkUpdateMonitor(log)
	if err != nil {
		return err
	}
	defer network.Close()
	finder := control.NewDefaultInterfaceFinder()
	def, err := tun.NewDefaultInterfaceMonitor(network, log, tun.DefaultInterfaceMonitorOptions{InterfaceFinder: finder})
	if err != nil {
		return err
	}
	defer def.Close()
	if err = network.Start(); err != nil {
		return err
	}
	if err = def.Start(); err != nil {
		return err
	}
	if def.DefaultInterface() == nil {
		return invalid
	}
	name := tun.CalculateInterfaceName("")
	if runtime.GOOS == "windows" {
		name = "PBoxTun" + endpoint(token)[:8]
	}
	if _, err = net.InterfaceByName(name); err == nil {
		return invalid
	}
	guard := time.AfterFunc(22*time.Second, func() { os.Exit(45) })
	defer guard.Stop()
	opts := tun.Options{Name: name, MTU: MaxIP, AutoRoute: true, StrictRoute: true, Logger: log, InterfaceMonitor: def, InterfaceFinder: finder,
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")}, Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe::1/126")}}
	dev, err := tun.New(opts)
	if err != nil {
		return err
	}
	defer dev.Close()
	return forward(wire, dev, token, name, guard)
}
func forward(wire *channel, dev tun.Tun, token, name string, guard *time.Timer) error {
	var err error
	if err = wire.send([]byte(token + name)); err != nil {
		return err
	}
	var signal [1]byte
	if n, e := wire.next(signal[:]); e != nil || n != 1 || signal[0] != 1 {
		return invalid
	}
	if err = dev.Start(); err != nil {
		return err
	}
	if err = wire.send([]byte{2}); err != nil {
		return err
	}
	guard.Stop()
	go wire.pulse()
	go func() {
		defer wire.Close()
		buf := make([]byte, MaxIP+tun.PacketOffset)
		for {
			n, e := dev.Read(buf)
			if e != nil {
				return
			}
			p, e := frame(buf[:n])
			if e != nil {
				continue
			}
			if wire.send(p) != nil {
				return
			}
		}
	}()
	buf := make([]byte, MaxIP+tun.PacketOffset)
	for {
		n, e := wire.readPacket(buf)
		if e != nil {
			return nil
		}
		if _, err = dev.Write(buf[:n]); err != nil {
			return err
		}
	}
}
