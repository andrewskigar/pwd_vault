//go:build linux || darwin || freebsd

package agent

import (
	"fmt"
	"os/exec"
	"syscall"
)

// startDetached runs `exe agent` as the leader of a new session, so the
// terminal's hangup and job-control signals do not reach it. Its standard
// streams are /dev/null, so it holds nothing of the terminal open, and it
// runs in /, so it keeps no directory (or file system) in use. It is
// released, not waited for: once the command exits, init adopts it.
func startDetached(exe string) error {
	cmd := exec.Command(exe, agentCommand)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Dir = "/"
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start the unlock agent: %w", err)
	}
	if err := cmd.Process.Release(); err != nil {
		return fmt.Errorf("release the unlock agent: %w", err)
	}
	return nil
}
