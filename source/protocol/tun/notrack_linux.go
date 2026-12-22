//go:build linux

package tun

import (
	"fmt"
	"os/exec"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/log"
)

const (
	// nobody 用户 UID - 用于绕过代理，pbox-tcping/cfip 以此用户运行
	NOBODY_UID = 65534
)

var (
	notrackEnabled bool
	notrackMutex   sync.Mutex
	notrackLogger  log.ContextLogger
)

// SetupTunNotrack 为 TUN 模式设置 NOTRACK 规则
// 绕开 conntrack 提升 SYN 扫描性能（对 TProxy 和 TUN 模式都有效）
func SetupTunNotrack(logger log.ContextLogger) {
	notrackMutex.Lock()
	defer notrackMutex.Unlock()

	if notrackEnabled {
		return
	}

	notrackLogger = logger

	// 检查 iptables 是否可用
	if _, err := exec.LookPath("iptables"); err != nil {
		if logger != nil {
			logger.Debug("[TUN-NOTRACK] iptables not found, skip")
		}
		return
	}

	// 先清理可能残留的旧规则（进程异常退出后可能残留）
	cleanupCmd := fmt.Sprintf("iptables -t raw -D OUTPUT -m owner --uid-owner %d -p tcp --syn -j CT --notrack", NOBODY_UID)
	for i := 0; i < 5; i++ { // 最多清理 5 条残留规则
		if execCmd(cleanupCmd) != nil {
			break
		}
		if logger != nil {
			logger.Debug("[TUN-NOTRACK] cleaned up stale rule")
		}
	}

	// 添加 NOTRACK 规则：对 nobody 用户的 SYN 包绕开 conntrack
	cmd := fmt.Sprintf("iptables -t raw -A OUTPUT -m owner --uid-owner %d -p tcp --syn -j CT --notrack", NOBODY_UID)
	if err := execCmd(cmd); err != nil {
		if logger != nil {
			logger.Warn("[TUN-NOTRACK] failed to add NOTRACK rule: ", err)
		}
		return
	}

	notrackEnabled = true
	if logger != nil {
		logger.Info("[TUN-NOTRACK] NOTRACK rule added for UID ", NOBODY_UID)
	}
}

// CleanupTunNotrack 清理 TUN 模式的 NOTRACK 规则
// 无论内存状态如何，都尝试清理规则（处理进程异常退出的情况）
func CleanupTunNotrack() {
	notrackMutex.Lock()
	defer notrackMutex.Unlock()

	// 无论 notrackEnabled 状态如何，都尝试清理规则
	// 这样可以处理进程异常退出后残留规则的情况
	cmd := fmt.Sprintf("iptables -t raw -D OUTPUT -m owner --uid-owner %d -p tcp --syn -j CT --notrack", NOBODY_UID)
	cleaned := false
	for i := 0; i < 5; i++ { // 最多清理 5 条残留规则
		if execCmd(cmd) != nil {
			break
		}
		cleaned = true
	}

	if cleaned && notrackLogger != nil {
		notrackLogger.Info("[TUN-NOTRACK] NOTRACK rule(s) removed")
	}

	notrackEnabled = false
}

func execCmd(command string) error {
	args := strings.Fields(command)
	if len(args) == 0 {
		return nil
	}
	cmd := exec.Command(args[0], args[1:]...)
	return cmd.Run()
}
