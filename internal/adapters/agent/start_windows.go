package agent

import (
	"context"
	"fmt"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// detachedStart returns the Start of SystemClient: it runs `exe agent` as a
// detached process and does not wait for it.
func detachedStart(env Env) func(context.Context) error {
	return func(context.Context) error {
		exe, err := env.Executable()
		if err != nil {
			return fmt.Errorf("find the save_pwd executable: %w", err)
		}
		return startDetached(exe)
	}
}

// startDetached runs `exe agent` with no console and in its own process
// group, so the terminal's Ctrl+C and closing do not reach it. It inherits
// no handles and gets no standard handles, so it holds nothing of the
// terminal open, and it runs in the executable's directory, so it keeps no
// other directory in use.
func startDetached(exe string) error {
	app, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return fmt.Errorf("start the unlock agent: %w", err)
	}
	cmdLine, err := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{exe, agentCommand}))
	if err != nil {
		return fmt.Errorf("start the unlock agent: %w", err)
	}
	dir, err := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return fmt.Errorf("start the unlock agent: %w", err)
	}
	// STARTF_USESTDHANDLES with the handles left zero gives the agent none.
	si := &windows.StartupInfo{Flags: windows.STARTF_USESTDHANDLES}
	si.Cb = uint32(unsafe.Sizeof(*si))
	var pi windows.ProcessInformation
	err = windows.CreateProcess(app, cmdLine, nil, nil, false,
		windows.DETACHED_PROCESS|windows.CREATE_NEW_PROCESS_GROUP, nil, dir, si, &pi)
	if err != nil {
		return fmt.Errorf("start the unlock agent: %w", err)
	}
	_ = windows.CloseHandle(pi.Thread)
	_ = windows.CloseHandle(pi.Process)
	return nil
}
