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
func elevated() bool { return windows.GetCurrentProcessToken().IsElevated() && !lowAllowed() }

// Some filtered child tokens keep TokenElevation even though their administrator
// SID is deny-only. Check effective groups and the mandatory integrity label.
func lowAllowed() bool { return ordinary(windows.GetCurrentProcessToken()) }
func ordinary(token windows.Token) bool {
	groups, err := token.GetTokenGroups()
	if err != nil {
		return false
	}
	admin, _ := windows.StringToSid("S-1-5-32-544")
	medium, _ := windows.StringToSid("S-1-16-8192")
	plus, _ := windows.StringToSid("S-1-16-8448")
	ok := false
	for _, g := range groups.AllGroups() {
		if g.Sid.Equals(admin) && g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
			return false
		}
		if g.Attributes&windows.SE_GROUP_INTEGRITY != 0 && (g.Sid.Equals(medium) || g.Sid.Equals(plus)) {
			ok = true
		}
	}
	return ok
}
