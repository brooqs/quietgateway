//go:build unix

package nginx

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// configureCommand places the nginx command in its own process group and
// terminates the entire group when the context expires. Without this, a child
// process can keep stdout or stderr open after the direct child is killed.
func configureCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}
