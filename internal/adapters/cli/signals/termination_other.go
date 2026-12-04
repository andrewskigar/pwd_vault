//go:build !windows

package signals

import (
	"os"
	"syscall"
)

// Termination returns the signals that stop a command: os.Interrupt
// and SIGTERM everywhere, plus SIGHUP outside Windows. Each call returns a
// new slice.
func Termination() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}
}
