// Package crashlog 提供崩溃日志记录功能
// 🔥 P-Box 魔改: 用于记录 panic 的完整堆栈信息到文件
package crashlog

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

var (
	logDir     string
	logDirOnce sync.Once
	logMu      sync.Mutex
)

// InitLogDir 初始化日志目录
// 如果未调用此函数，将使用可执行文件所在目录的 ../logs
func InitLogDir(dir string) {
	logDirOnce.Do(func() {
		logDir = dir
	})
}

// getLogDir 获取日志目录
func getLogDir() string {
	if logDir != "" {
		return logDir
	}
	// 默认使用可执行文件目录的 ../logs
	if exePath, err := os.Executable(); err == nil {
		return filepath.Join(filepath.Dir(exePath), "..", "logs")
	}
	return "/tmp"
}

// RecordPanic 记录 panic 信息到文件
// 参数:
//   - location: 发生 panic 的位置描述（如 "packetConnectionCopy"）
//   - recovered: recover() 返回的值
//   - extraInfo: 额外的上下文信息（可选）
//
// 返回 error 对象，方便调用方处理
func RecordPanic(location string, recovered interface{}, extraInfo ...string) error {
	if recovered == nil {
		return nil
	}

	now := time.Now()
	stack := string(debug.Stack())

	// 构建崩溃日志内容
	var sb strings.Builder
	sb.WriteString("\n")
	sb.WriteString(strings.Repeat("=", 80))
	sb.WriteString("\n")
	sb.WriteString(fmt.Sprintf("[%s] PANIC RECOVERED\n", now.Format("2006-01-02 15:04:05.000")))
	sb.WriteString(fmt.Sprintf("Location: %s\n", location))
	sb.WriteString(fmt.Sprintf("Error: %v\n", recovered))

	// 添加额外信息
	if len(extraInfo) > 0 {
		sb.WriteString("\n--- Extra Info ---\n")
		for _, info := range extraInfo {
			sb.WriteString(info)
			sb.WriteString("\n")
		}
	}

	sb.WriteString("\n--- Stack Trace ---\n")
	sb.WriteString(stack)
	sb.WriteString(strings.Repeat("=", 80))
	sb.WriteString("\n")

	crashLog := sb.String()

	// 写入文件
	logMu.Lock()
	defer logMu.Unlock()

	dir := getLogDir()
	if err := os.MkdirAll(dir, 0755); err != nil {
		// 如果无法创建目录，输出到 stderr
		os.Stderr.WriteString(crashLog)
		return fmt.Errorf("panic at %s: %v", location, recovered)
	}

	logFile := filepath.Join(dir, "singbox-panic.log")
	f, err := os.OpenFile(logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		os.Stderr.WriteString(crashLog)
		return fmt.Errorf("panic at %s: %v", location, recovered)
	}
	defer f.Close()

	f.WriteString(crashLog)

	// 同时输出到 stderr（便于 journalctl 查看）
	os.Stderr.WriteString(fmt.Sprintf("[PANIC] %s: %v (详细信息已写入 %s)\n", location, recovered, logFile))

	return fmt.Errorf("panic at %s: %v", location, recovered)
}

// WrapWithRecover 包装函数，自动捕获 panic
// 用法:
//
//	go crashlog.WrapWithRecover("myFunction", func() {
//	    // 你的代码
//	})
func WrapWithRecover(location string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			RecordPanic(location, r)
		}
	}()
	fn()
}

// SafeGo 安全地启动 goroutine，自动捕获 panic
// 用法:
//
//	crashlog.SafeGo("myGoroutine", func() {
//	    // 你的代码
//	})
func SafeGo(location string, fn func()) {
	go WrapWithRecover(location, fn)
}

// SafeGoWithContext 安全地启动 goroutine，支持传递上下文信息
// 用法:
//
//	crashlog.SafeGoWithContext("myGoroutine", []string{"destination: 1.2.3.4:80"}, func() {
//	    // 你的代码
//	})
func SafeGoWithContext(location string, contextInfo []string, fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				RecordPanic(location, r, contextInfo...)
			}
		}()
		fn()
	}()
}

// DeferRecover 用于在 defer 中捕获 panic
// 用法:
//
//	func myFunc() {
//	    defer crashlog.DeferRecover("myFunc")
//	    // 你的代码
//	}
func DeferRecover(location string, extraInfo ...string) {
	if r := recover(); r != nil {
		RecordPanic(location, r, extraInfo...)
	}
}

// MustRecover 与 DeferRecover 类似，但会重新抛出 panic（用于关键路径）
// 用法:
//
//	func criticalFunc() {
//	    defer crashlog.MustRecover("criticalFunc")
//	    // 你的代码
//	}
func MustRecover(location string, extraInfo ...string) {
	if r := recover(); r != nil {
		RecordPanic(location, r, extraInfo...)
		panic(r) // 重新抛出
	}
}
