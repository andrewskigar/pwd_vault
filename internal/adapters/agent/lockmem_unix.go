//go:build linux || darwin || freebsd

package agent

import "golang.org/x/sys/unix"

// lockMemory keeps b's pages in RAM (mlock), so they are never swapped out.
func lockMemory(b []byte) error {
	return unix.Mlock(b)
}
