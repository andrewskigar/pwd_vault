//go:build windows || linux || darwin || freebsd

package agent

import "fmt"

// hardenProcess keeps the agent's memory, and with it every vault key, out of
// crash dumps (disableCrashDumps of each OS). Tests replace it.
var hardenProcess = disableCrashDumps

// harden runs hardenProcess. Serve calls it before it listens, so no key
// reaches a process that a crash could still dump; an agent that cannot
// harden itself does not serve (it fails closed).
func harden() error {
	if err := hardenProcess(); err != nil {
		return fmt.Errorf("keep the unlock agent out of crash dumps: %w", err)
	}
	return nil
}
