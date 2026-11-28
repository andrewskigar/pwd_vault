//go:build darwin || freebsd

package agent

// disableCrashDumps sets the core file limit to 0, which both kernels honour
// for every core file. FreeBSD's procctl(PROC_TRACE_CTL) has no wrapper in
// golang.org/x/sys, so the agent does not call it (see ADR-0005).
func disableCrashDumps() error { return noCoreFiles() }
