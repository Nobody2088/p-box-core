//go:build pbox_hosted_check && (darwin || windows)

package tunbridge

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

func TestHostedInterface(t *testing.T) { hosted(t, false) }
func hosted(t *testing.T, full bool) {
	if os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("PBOX_RESERVED_ONLY") != "1" {
		t.Skip()
	}
	if runtime.GOOS == "darwin" && os.Getuid() != 0 {
		t.Fatal("no privilege")
	}
	watchdog := time.AfterFunc(20*time.Second, func() { os.Exit(42) })
	defer watchdog.Stop()
	tokenBytes := make([]byte, 32)
	rand.Read(tokenBytes)
	token := hex.EncodeToString(tokenBytes)
	name := tun.CalculateInterfaceName("")
	if runtime.GOOS == "windows" {
		name = "PBoxTun" + endpoint(token)[:8]
	}
	if _, err := net.InterfaceByName(name); err == nil {
		t.Fatal("interface conflict")
	}
	log := logger.NOP()
	monitor, err := tun.NewNetworkUpdateMonitor(log)
	if err != nil {
		t.Fatal(err)
	}
	defer monitor.Close()
	def, err := tun.NewDefaultInterfaceMonitor(monitor, log, tun.DefaultInterfaceMonitorOptions{InterfaceFinder: control.NewDefaultInterfaceFinder()})
	if err != nil {
		t.Fatal(err)
	}
	defer def.Close()
	if err = monitor.Start(); err != nil {
		t.Fatal(err)
	}
	if err = def.Start(); err != nil {
		t.Fatal(err)
	}
	prefix := func(v string) []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(v)} }
	opts := tun.Options{Name: name, MTU: 1500, AutoRoute: true, StrictRoute: false, DNSMode: tun.DNSModeDisabled, Logger: log, InterfaceMonitor: def, InterfaceFinder: control.NewDefaultInterfaceFinder(),
		Inet4Address: prefix("198.18.254.1/30"), Inet6Address: prefix("2001:db8:fffe::1/126"),
		Inet4RouteAddress: prefix("192.0.2.170/32"), Inet6RouteAddress: prefix("2001:db8::170/128")}
	ranges, err := opts.BuildAutoRouteRanges(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range ranges {
		switch v.String() {
		case "198.18.254.0/30", "2001:db8:fffe::/126", "192.0.2.170/32", "2001:db8::170/128":
		default:
			t.Fatal("unexpected route")
		}
	}
	dev, err := tun.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			dev.Close()
		}
	}()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestBridgeChild$", "-test.v")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(), "PBOX_BRIDGE_TEST_TOKEN="+token)
	if full {
		var cleanup func()
		cmd, cleanup = restricted(t, token)
		defer cleanup()
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	var c net.Conn
	for i := 0; i < 50; i++ {
		c, err = dial(token)
		if err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" && !peer(c, cmd.Process.Pid) {
		t.Fatal("PID check")
	}
	wire := link(c)
	defer wire.Close()
	t.Log("real adapter opened; only reserved routes; adapter DNS disabled")
	guard := time.AfterFunc(15*time.Second, func() { os.Exit(47) })
	defer guard.Stop()
	var failed chan error
	if full {
		failed = make(chan error, 1)
		go func() {
			defer cmd.Process.Kill()
			time.Sleep(1500 * time.Millisecond)
			for _, f := range []struct{ network, ip, src string }{{"udp4", "192.0.2.170", "198.18.254.1"}, {"udp6", "2001:db8::170", "2001:db8:fffe::1"}} {
				if err := queryAdapter(f.network, f.ip, f.src); err != nil {
					failed <- err
					return
				}
			}
			failed <- nil
		}()
	}
	err = forward(wire, dev, token, name, guard)
	if err != nil {
		t.Fatal(err)
	}
	if full {
		if e := <-failed; e != nil {
			t.Fatal(e)
		}
		t.Log("full gVisor core passed A-record DNS over virtual IPv4 and IPv6")
	}
	if err = cmd.Wait(); err != nil && !full {
		t.Fatal(err)
	}
	err = dev.Close()
	closed = true
	if err != nil {
		t.Fatal(err)
	}
	t.Log("abrupt peer exit released tunnel")
	for i := 0; i < 25; i++ {
		if _, err = net.InterfaceByName(name); err != nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("adapter not removed")
}

func TestBridgeChild(t *testing.T) {
	token := os.Getenv("PBOX_BRIDGE_TEST_TOKEN")
	if os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || !Valid(token) {
		t.Skip()
	}
	ln, err := listen(token)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ln.Accept()
	ln.Close()
	if err != nil || !peer(c, 0) {
		t.Fatal("client check")
	}
	dev, err := accept(c, token, &tun.Options{InterfaceMonitor: &mockMonitor{}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = dev.Start(); err != nil {
		t.Fatal(err)
	}
	forms := []struct {
		network, peer, src string
		offset             int
	}{{"udp4", "192.0.2.170", "198.18.254.1", 20}, {"udp6", "2001:db8::170", "2001:db8:fffe::1", 40}}
	for _, f := range forms {
		var conn *net.UDPConn
		for i := 0; i < 12; i++ {
			conn, err = net.DialUDP(f.network, nil, &net.UDPAddr{IP: net.ParseIP(f.peer), Port: 50535})
			if err == nil && conn.LocalAddr().(*net.UDPAddr).IP.Equal(net.ParseIP(f.src)) {
				break
			}
			if conn != nil {
				conn.Close()
				conn = nil
			}
			time.Sleep(200 * time.Millisecond)
		}
		if conn == nil {
			t.Fatal("no virtual source for", f.network)
		}
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		defer conn.Close()
		echo := make([]byte, 24)
		rand.Read(echo)
		if _, err = conn.Write(echo); err != nil {
			t.Fatal(err)
		}
		frame := make([]byte, 2048)
		for {
			n, err := dev.Read(frame)
			if err != nil {
				t.Fatal(err)
			}
			buf := frame[tun.PacketOffset:n]
			if len(buf) != len(echo)+f.offset+8 || !bytes.Equal(buf[f.offset+8:], echo) {
				continue
			}
			// Swap addresses and ports. Both sums are invariant under this permutation.
			iplen := 4
			if f.offset == 40 {
				iplen = 16
			}
			for j := f.offset - 2*iplen; j < f.offset-iplen; j++ {
				buf[j], buf[j+iplen] = buf[j+iplen], buf[j]
			}
			for j := f.offset; j < f.offset+2; j++ {
				buf[j], buf[j+2] = buf[j+2], buf[j]
			}
			if _, err = dev.Write(frame[:n]); err != nil {
				t.Fatal(err)
			}
			break
		}
		n, err := conn.Read(frame)
		if err != nil || !bytes.Equal(frame[:n], echo) {
			t.Fatal(f.network, "echo failed", err)
		}
		t.Log(f.network, "reserved route packet roundtrip OK")
	}

	fmt.Println("leaving without explicit Close")
	os.Exit(0)
}

type mockMonitor struct{ tun.DefaultInterfaceMonitor }

func (*mockMonitor) RegisterMyInterface(string) {}

func queryAdapter(network, ip, src string) error {
	for i := 0; i < 10; i++ {
		c, err := net.DialUDP(network, nil, &net.UDPAddr{IP: net.ParseIP(ip), Port: 53})
		if err != nil {
			time.Sleep(time.Millisecond * 120)
			continue
		}
		if !c.LocalAddr().(*net.UDPAddr).IP.Equal(net.ParseIP(src)) {
			c.Close()
			time.Sleep(time.Millisecond * 120)
			continue
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2200 * time.Millisecond))
		q := []byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4, 'p', 'b', 'o', 'x', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1}
		if _, e := c.Write(q); e != nil {
			return e
		}
		var b [512]byte
		n, e := c.Read(b[:])
		if e != nil {
			return e
		}
		if n < 16 || b[0] != 1 || b[1] != 2 || !bytes.Contains(b[:n], []byte{192, 0, 2, 99}) {
			return fmt.Errorf("unexpected DNS response")
		}
		return nil
	}
	return fmt.Errorf("virtual address not selected: %s", network)
}
