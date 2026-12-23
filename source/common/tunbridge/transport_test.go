//go:build darwin || windows

package tunbridge

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestFrames(t *testing.T) {
	v4 := make([]byte, 20)
	v4[0] = 0x45
	v4[3] = 20
	v6 := make([]byte, 40)
	v6[0] = 0x60
	if !validIP(v4) || !validIP(v6) || validIP(v4[:19]) || validIP(v6[:39]) || validIP(make([]byte, MaxIP+1)) {
		t.Fatal("frame validation")
	}
	if !Valid(strings.Repeat("f", 64)) || Valid(strings.Repeat("x", 64)) {
		t.Fatal("token validation")
	}
	a, b := net.Pipe()
	defer b.Close()
	w := link(a)
	defer w.Close()
	go b.Write([]byte{0, 0, 255, 255})
	if _, err := w.next(make([]byte, MaxIP)); err != invalid {
		t.Fatal("length or heartbeat")
	}
	if w.send(make([]byte, MaxIP+1)) != invalid {
		t.Fatal("overlarge sent")
	}
}
func TestPeerExit(t *testing.T) {
	a, b := net.Pipe()
	w := link(a)
	result := make(chan error, 1)
	go func() { _, err := w.next(make([]byte, MaxIP)); result <- err }()
	b.Close()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("peer EOF")
		}
	case <-time.After(time.Second):
		t.Fatal("hung")
	}
	w.Close()
	w.Close()
}
