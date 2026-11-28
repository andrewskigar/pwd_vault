//go:build darwin || freebsd

package agent_test

// hardenedState is crashDumpState once the agent is hardened.
const hardenedState = "core=0/0"

// crashDumpState is the process's core file limit.
func crashDumpState() string { return coreLimit() }
