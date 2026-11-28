package agent

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// disableCrashDumps clears the process's dumpable flag and sets its core
// file limit to 0. The flag also covers a core_pattern that pipes dumps to a
// helper such as systemd-coredump or apport, which RLIMIT_CORE does not
// reliably stop, and it keeps other processes of the user from attaching
// with ptrace unless they hold CAP_SYS_PTRACE. The agent never calls execve,
// which would set the flag again.
func disableCrashDumps() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_DUMPABLE, 0): %w", err)
	}
	return noCoreFiles()
}
