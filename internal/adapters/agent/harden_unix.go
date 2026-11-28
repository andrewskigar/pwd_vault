//go:build linux || darwin || freebsd

package agent

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// noCoreFiles sets the core file limit, soft and hard, to 0, so the kernel
// writes no core file for this process. Lowering the hard limit cannot be
// undone without privilege.
func noCoreFiles() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("setrlimit(RLIMIT_CORE, 0): %w", err)
	}
	return nil
}
