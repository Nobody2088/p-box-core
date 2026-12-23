//go:build pbox_hosted_check && windows

package tunbridge

import (
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"unsafe"
)

func TestFullWindows(t *testing.T) { hosted(t, true) }
func restricted(t *testing.T, token string) (*exec.Cmd, func()) {
	var current, low windows.Token
	if e := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &current); e != nil {
		t.Fatal(e)
	}
	defer current.Close()
	if !current.IsElevated() {
		t.Fatal("hosted worker not elevated")
	}
	ba, _ := windows.StringToSid("S-1-5-32-544")
	drop := windows.SIDAndAttributes{Sid: ba}
	ok, _, e := windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken").Call(uintptr(current), 1, 1, uintptr(unsafe.Pointer(&drop)), 0, 0, 0, 0, uintptr(unsafe.Pointer(&low)))
	if ok == 0 {
		t.Fatal(e)
	}
	defer func() {
		if t.Failed() {
			low.Close()
		}
	}()
	sid, _ := windows.StringToSid("S-1-16-8192")
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: sid, Attributes: 0x20}}
	if err := windows.SetTokenInformation(low, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)), label.Size()); err != nil {
		t.Fatal(err)
	}
	if low.IsElevated() {
		t.Fatal("restricted token still elevated")
	}
	t.Log("privileged parent / restricted medium integrity child, no admin SID")
	cfg := `{"log":{"level":"error"},"inbounds":[{"type":"tun","address":["198.18.254.1/30","2001:db8:fffe::1/126"],"mtu":9000,"auto_route":true,"route_address":["192.0.2.170/32","2001:db8::170/128"],"stack":"gvisor"}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"auto_detect_interface":true,"rules":[{"port":[53],"action":"hijack-dns"},{"action":"reject"}]},"dns":{"servers":[{"type":"hosts","tag":"example","predefined":{"pbox.test":["192.0.2.99"]}}],"final":"example"}}`
	file := "isolated.json"
	if err := os.WriteFile(file, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(`中文 桥接\P-BOX Core.exe`, "run", "-c", file)
	cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(low)}
	cmd.Stderr = os.Stderr
	cmd.Stdout = os.Stdout
	cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), "PATH=" + os.Getenv("SystemRoot") + `\System32`, "TEMP=" + os.TempDir(), "PBOX_TUN_SESSION=" + token}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	return cmd, func() { stdin.Close(); low.Close(); os.Remove(file) }
}
