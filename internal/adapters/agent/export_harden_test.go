//go:build windows || linux || darwin || freebsd

package agent

import "testing"

// SetHardening replaces, until the test ends, the step that keeps the agent
// out of crash dumps, so a test can see when Serve runs it or make it fail.
func SetHardening(t testing.TB, harden func() error) {
	t.Helper()
	previous := hardenProcess
	hardenProcess = harden
	t.Cleanup(func() { hardenProcess = previous })
}
