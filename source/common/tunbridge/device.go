//go:build darwin || windows

package tunbridge

import (
	"crypto/subtle"
	"fmt"
	tun "github.com/sagernet/sing-tun"
	"io"
	"net"
	"os"
	"regexp"
	"sync"
	"time"
)

type Device struct {
	wire  *channel
	name  string
	ready chan struct{}
	once  sync.Once
	close sync.Once
}

func Open(token string, options *tun.Options) (tun.Tun, error) {
	if !Valid(token) || options.MTU != MaxIP || !lowAllowed() {
		return nil, invalid
	}
	ln, err := listen(token)
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	guard := time.AfterFunc(110*time.Second, func() { ln.Close() })
	defer guard.Stop()
	fmt.Fprintln(os.Stderr, "PBOX_TUN_WAIT_V1")
	c, err := ln.Accept()
	if err != nil {
		return nil, err
	}
	if !peer(c, 0) {
		c.Close()
		return nil, invalid
	}
	return accept(c, token, options, true)
}
func accept(c net.Conn, token string, options *tun.Options, watch bool) (tun.Tun, error) {
	w := link(c)
	buf := make([]byte, 128)
	n, err := w.next(buf)
	if err != nil || n <= 64 || subtle.ConstantTimeCompare(buf[:64], []byte(token)) != 1 {
		w.Close()
		return nil, invalid
	}
	name := string(buf[64:n])
	if !regexp.MustCompile("^(utun[0-9]{1,6}|PBoxTun[0-9a-f]{8})$").MatchString(name) {
		w.Close()
		return nil, invalid
	}
	options.Name = name
	options.InterfaceMonitor.RegisterMyInterface(name)
	d := &Device{wire: w, name: name, ready: make(chan struct{})}
	if watch {
		go func() { _, _ = io.Copy(io.Discard, os.Stdin); d.Close(); os.Exit(0) }()
	}
	return d, nil
}
func (d *Device) Name() (string, error)                  { return d.name, nil }
func (d *Device) UpdateRouteOptions(o tun.Options) error { return invalid }
func (d *Device) Start() error {
	if e := d.wire.send([]byte{1}); e != nil {
		return e
	}
	var reply [1]byte
	if n, e := d.wire.next(reply[:]); n != 1 || e != nil || reply[0] != 2 {
		return invalid
	}
	if _, e := net.InterfaceByName(d.name); e != nil {
		return e
	}
	d.once.Do(func() { close(d.ready) })
	go d.wire.pulse()
	fmt.Fprintln(os.Stderr, "PBOX_TUN_ACTIVE_V1")
	return nil
}
func (d *Device) Read(buf []byte) (int, error) {
	select {
	case <-d.ready:
	case <-d.wire.done:
		return 0, net.ErrClosed
	}
	n, err := d.wire.readPacket(buf)
	if err != nil {
		d.Close()
		return 0, net.ErrClosed
	}
	return n, nil
}
func (d *Device) Write(buf []byte) (int, error) {
	select {
	case <-d.ready:
	case <-d.wire.done:
		return 0, net.ErrClosed
	}
	p, e := frame(buf)
	if e != nil {
		return 0, e
	}
	if e = d.wire.send(p); e != nil {
		return 0, e
	}
	return len(buf), nil
}
func (d *Device) Close() error {
	d.close.Do(func() { d.wire.Close(); fmt.Fprintln(os.Stderr, "PBOX_TUN_CLOSED_V1") })
	return nil
}
