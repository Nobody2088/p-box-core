//go:build pbox_hosted_check && darwin

package tunbridge

import (
	"os/exec"
	"testing"
)

func restricted(t *testing.T, token string) (*exec.Cmd, func()) {
	t.Fatal("unsupported")
	return nil, nil
}
