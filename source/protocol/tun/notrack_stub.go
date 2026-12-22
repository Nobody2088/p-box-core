//go:build !linux

package tun

import "github.com/sagernet/sing-box/log"

// SetupTunNotrack 非 Linux 平台空实现
func SetupTunNotrack(logger log.ContextLogger) {}

// CleanupTunNotrack 非 Linux 平台空实现
func CleanupTunNotrack() {}
