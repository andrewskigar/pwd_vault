//go:build windows || linux || darwin || freebsd

package agent

import "fmt"

// harden keeps the agent's memory, and with it every vault key, out of crash
// dumps (disableCrashDumps of each OS). Serve calls it before it listens, so
// no key reaches a process that a crash could still dump; an agent that
// cannot harden itself does not serve (it fails closed). Tests replace it.
var harden = func() error {
	if err := disableCrashDumps(); err != nil {
		return fmt.Errorf("keep the unlock agent out of crash dumps: %w", err)
	}
	return nil
}
