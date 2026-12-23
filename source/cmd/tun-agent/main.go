//go:build windows || darwin

package main

import (
	"github.com/sagernet/sing-box/common/tunbridge"
	"os"
	"strconv"
)

func main() {
	if len(os.Args) != 3 {
		os.Exit(2)
	}
	pid, e := strconv.Atoi(os.Args[2])
	if e != nil || strconv.Itoa(pid) != os.Args[2] {
		os.Exit(2)
	}
	if tunbridge.Run(os.Args[1], pid) != nil {
		os.Exit(3)
	}
}
