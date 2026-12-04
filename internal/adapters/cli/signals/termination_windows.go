package signals

import (
	"os"
	"syscall"
)

// Termination returns the signals that stop a command: os.Interrupt
// and SIGTERM. Windows never delivers SIGHUP; Go reports console close,
// logoff and shutdown as SIGTERM. Each call returns a new slice.
func Termination() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}
