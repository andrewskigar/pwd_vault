package agent

import (
	"errors"

	"golang.org/x/sys/windows"
)

// PostSessionLock posts the session-lock notification to the hidden window
// of every session watch in this process, as Windows does when the user
// locks the workstation. It fails when no watch is running.
func PostSessionLock() error {
	sessionWatches.mu.Lock()
	defer sessionWatches.mu.Unlock()
	if len(sessionWatches.byWindow) == 0 {
		return errors.New("no session watch is running")
	}
	for hwnd := range sessionWatches.byWindow {
		if err := postMessage(hwnd, wmWTSSessionChange, windows.WTS_SESSION_LOCK); err != nil {
			return err
		}
	}
	return nil
}
