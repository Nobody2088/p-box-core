//go:build !generate_completions

package main

import (
	"os"
	"path/filepath"

	"github.com/sagernet/sing-box/common/crashlog"
	"github.com/sagernet/sing-box/log"
)

func main() {
	// [P-Box] 初始化崩溃日志目录
	if exePath, err := os.Executable(); err == nil {
		logDir := filepath.Join(filepath.Dir(exePath), "..", "logs")
		crashlog.InitLogDir(logDir)
	}

	// [P-Box] 崩溃日志记录 - 记录 main goroutine 的 panic 后重新抛出。
	// 必须用 MustRecover：DeferRecover 只记录不重抛，main 会正常返回、进程退出码为 0，
	// systemd 的 Restart=on-failure 与 P-Box watchdog 都据退出码判断，静默不拉起。
	defer crashlog.MustRecover("main.main")

	if err := mainCommand.Execute(); err != nil {
		log.Fatal(err)
	}
}
