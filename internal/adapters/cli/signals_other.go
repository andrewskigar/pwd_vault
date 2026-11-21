//go:build !windows

package cli

import (
	"os"
	"syscall"
)

// TerminationSignals returns the signals that stop a command: os.Interrupt
// and SIGTERM everywhere, plus SIGHUP outside Windows. Each call returns a
// new slice.
func TerminationSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}
}
