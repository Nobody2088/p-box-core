//go:build (darwin && !ios) || windows

package tun

import (
	"github.com/sagernet/sing-box/common/tunbridge"
	tun "github.com/sagernet/sing-tun"
	"os"
)

func openDesktopTun(o *tun.Options) (tun.Tun, error) {
	if token := os.Getenv("PBOX_TUN_SESSION"); token != "" {
		return tunbridge.Open(token, o)
	}
	return tun.New(*o)
}
