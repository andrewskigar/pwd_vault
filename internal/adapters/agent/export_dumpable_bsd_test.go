//go:build darwin || freebsd

package agent

import "testing"

// MakeDumpable is a no-op here: the hardening only lowers RLIMIT_CORE, which
// does not hide the process from the agent's executable check.
func MakeDumpable(testing.TB) {}
