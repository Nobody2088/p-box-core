//go:build darwin || windows

// Package tunbridge provides one pre-authorized desktop TUN session.
// Frames are bounded IP packets. The only control messages are start and liveness.
package tunbridge

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	tun "github.com/sagernet/sing-tun"
	"io"
	"net"
	"regexp"
	"sync"
	"time"
)

const MaxIP = 9000

var session = regexp.MustCompile("^[a-f0-9]{64}$")
var invalid = errors.New("invalid P-BOX TUN session")

func endpoint(token string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte("PBOX-tun-1:"+token)))[:40]
}
func Valid(token string) bool { return session.MatchString(token) }
func validIP(p []byte) bool {
	if len(p) < 20 || len(p) > MaxIP {
		return false
	}
	switch p[0] >> 4 {
	case 4:
		return int(p[0]&15) >= 5 && int(p[0]&15)*4 <= len(p) && int(binary.BigEndian.Uint16(p[2:])) == len(p)
	case 6:
		return len(p) >= 40 && int(binary.BigEndian.Uint16(p[4:]))+40 == len(p)
	}
	return false
}

type channel struct {
	net.Conn
	out  sync.Mutex
	done chan struct{}
	once sync.Once
	buf  [MaxIP + 2]byte
}

func link(c net.Conn) *channel  { return &channel{Conn: c, done: make(chan struct{})} }
func (w *channel) Close() error { w.once.Do(func() { close(w.done); w.Conn.Close() }); return nil }
func (w *channel) send(p []byte) error {
	if len(p) > MaxIP {
		return invalid
	}
	w.out.Lock()
	defer w.out.Unlock()
	binary.BigEndian.PutUint16(w.buf[:2], uint16(len(p)))
	copy(w.buf[2:], p)
	w.SetWriteDeadline(time.Now().Add(4 * time.Second))
	n, e := w.Conn.Write(w.buf[:len(p)+2])
	if n != len(p)+2 || e != nil {
		w.Close()
		return io.ErrClosedPipe
	}
	return nil
}
func (w *channel) next(p []byte) (int, error) {
	var h [2]byte
	for {
		w.SetReadDeadline(time.Now().Add(8 * time.Second))
		if _, e := io.ReadFull(w.Conn, h[:]); e != nil {
			return 0, e
		}
		n := int(binary.BigEndian.Uint16(h[:]))
		if n == 0 {
			continue
		}
		if n > MaxIP || n > len(p) {
			return 0, invalid
		}
		return io.ReadFull(w.Conn, p[:n])
	}
}
func (w *channel) pulse() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-w.done:
			return
		case <-ticker.C:
			if w.send(nil) != nil {
				return
			}
		}
	}
}
func frame(p []byte) ([]byte, error) {
	if len(p) < tun.PacketOffset+20 || !validIP(p[tun.PacketOffset:]) {
		return nil, invalid
	}
	return p[tun.PacketOffset:], nil
}
func (w *channel) readPacket(buf []byte) (int, error) {
	if len(buf) < tun.PacketOffset+20 {
		return 0, invalid
	}
	p := buf[tun.PacketOffset:]
	n, err := w.next(p)
	if err != nil {
		return 0, err
	}
	if !validIP(p[:n]) {
		return 0, invalid
	}
	if tun.PacketOffset > 0 {
		tun.PacketFillHeader(buf[:tun.PacketOffset], int(p[0]>>4))
	}
	return n + tun.PacketOffset, nil
}
