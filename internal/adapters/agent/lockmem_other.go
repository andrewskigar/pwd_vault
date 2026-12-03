//go:build !windows && !linux && !darwin && !freebsd

package agent

import "errors"

// lockMemory is unsupported here; no agent runs on this platform anyway.
func lockMemory([]byte) error {
	return errors.New("locking memory is not supported on this platform")
}
