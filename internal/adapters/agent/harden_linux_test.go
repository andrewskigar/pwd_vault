package agent_test

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// hardenedState is crashDumpState once the agent is hardened.
const hardenedState = "dumpable=0 core=0/0"

// crashDumpState is whether the kernel may dump this process
// (PR_GET_DUMPABLE) and its core file limit.
func crashDumpState() string {
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return "dumpable=" + err.Error() + " " + coreLimit()
	}
	return fmt.Sprintf("dumpable=%d %s", dumpable, coreLimit())
}
