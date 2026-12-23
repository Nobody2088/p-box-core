package tunbridge

import (
	"golang.org/x/sys/unix"
	"net"
	"os"
)

func address(token string) string { return "/private/tmp/pbox-" + endpoint(token) + ".sock" }
func listen(token string) (net.Listener, error) {
	ln, e := net.Listen("unix", address(token))
	if e != nil {
		return nil, e
	}
	if e = os.Chmod(address(token), 0600); e != nil {
		ln.Close()
		return nil, e
	}
	return ln, nil
}
func dial(token string) (net.Conn, error) { return net.Dial("unix", address(token)) }
func peer(c net.Conn, pid int) bool {
	raw, e := c.(*net.UnixConn).SyscallConn()
	if e != nil {
		return false
	}
	var ok bool
	e = raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err != nil {
			return
		}
		if pid == 0 {
			ok = cred.Uid == 0
			return
		}
		other, err := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		ok = err == nil && other == pid && cred.Uid != 0
	})
	return e == nil && ok
}
func elevated() bool   { return os.Geteuid() == 0 }
func lowAllowed() bool { return !elevated() }
