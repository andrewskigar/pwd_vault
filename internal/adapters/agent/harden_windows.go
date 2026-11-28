package agent

import "golang.org/x/sys/windows"

// disableCrashDumps sets SEM_NOGPFAULTERRORBOX, so that a crash ends the
// agent without Windows Error Reporting, which is what writes a dump. The Go
// runtime sets the flag itself at start, but GOTRACEBACK=wer clears it again,
// and the agent inherits its environment from whoever ran unlock. It cannot
// fail.
//
// x/sys has no GetErrorMode, so the first call reads the mode while setting
// only the flag, and the second puts the other bits back. Nothing else runs
// in the agent yet, so the moment between them does not matter.
func disableCrashDumps() error {
	mode := windows.SetErrorMode(windows.SEM_NOGPFAULTERRORBOX)
	windows.SetErrorMode(mode | windows.SEM_NOGPFAULTERRORBOX)
	return nil
}
