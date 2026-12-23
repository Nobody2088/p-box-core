package tunbridge

import (
	"github.com/tailscale/go-winio"
	"golang.org/x/sys/windows"
	"net"
	"time"
)

func address(token string) string { return `\\.\pipe\pbox-` + endpoint(token) }
func listen(token string) (net.Listener, error) {
	return winio.ListenPipe(address(token), &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;BA)(A;;GA;;;SY)(A;;GA;;;OW)", InputBufferSize: 65536, OutputBufferSize: 65536})
}
func dial(token string) (net.Conn, error) {
	t := time.Second
	return winio.DialPipe(address(token), &t)
}
func peer(c net.Conn, pid int) bool {
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return false
	}
	var id uint32
	if pid > 0 {
		return windows.GetNamedPipeServerProcessId(windows.Handle(f.Fd()), &id) == nil && id == uint32(pid)
	}
	if windows.GetNamedPipeClientProcessId(windows.Handle(f.Fd()), &id) != nil || id == 0 {
		return false
	}
	// The elevated peer proves knowledge of the random handoff token as well.
	return true
}
func elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }
