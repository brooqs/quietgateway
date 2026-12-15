//go:build windows

package nginx

import "os/exec"

func configureCommand(cmd *exec.Cmd) {
	// CommandContext terminates the direct child on timeout, and WaitDelay
	// closes inherited pipes if a descendant keeps them open.
}
