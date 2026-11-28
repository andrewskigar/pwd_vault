//go:build linux || darwin || freebsd

package agent

import (
	"context"
	"fmt"
	"os/exec"
	"syscall"
)

// detachedStart returns the Start of SystemClient: it runs `exe agent` as a
// detached process and does not wait for it.
func detachedStart(env Env) func(context.Context) error {
	return func(context.Context) error {
		exe, err := env.Executable()
		if err != nil {
			return fmt.Errorf("find the save_pwd executable: %w", err)
		}
		return startDetached(exe)
	}
}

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
