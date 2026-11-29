package agent

import (
	"fmt"
	"net"

	"golang.org/x/sys/windows"
)

// peerExecutable names the executable of the process that opened the pipe:
// its pid from GetNamedPipeClientProcessId, then QueryFullProcessImageName.
func peerExecutable(conn net.Conn) (string, error) {
	pc, ok := conn.(*pipeConn)
	if !ok {
		return "", errNotPipe
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(pc.handle, &pid); err != nil {
		return "", fmt.Errorf("identify the process at the other end of the pipe: %w", err)
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", fmt.Errorf("open process %d: %w", pid, err)
	}
	defer func() { _ = windows.CloseHandle(process) }()
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(process, 0, &buf[0], &n); err != nil {
		return "", fmt.Errorf("read the image of process %d: %w", pid, err)
	}
	return windows.UTF16ToString(buf[:n]), nil
}
