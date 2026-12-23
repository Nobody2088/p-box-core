//go:build (!darwin && !windows) || ios

package tun

import tun "github.com/sagernet/sing-tun"

func openDesktopTun(o *tun.Options) (tun.Tun, error) { return tun.New(*o) }
