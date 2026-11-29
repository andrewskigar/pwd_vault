package agent

import (
	"bytes"
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

var errProcArgs = errors.New("cannot read the client's executable path")

// peerExecutable names the executable of the process that connected: its
// pid from LOCAL_PEERPID, then the executable path that kern.procargs2
// reports for it (a 32-bit argc, then the NUL-terminated path).
func peerExecutable(conn net.Conn) (string, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return "", errNotSocket
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return "", err
	}
	var pid int
	var pidErr error
	if err := raw.Control(func(fd uintptr) {
		pid, pidErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	}); err != nil {
		return "", err
	}
	if pidErr != nil {
		return "", pidErr
	}
	args, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return "", err
	}
	if len(args) < 5 {
		return "", errProcArgs
	}
	path, _, found := bytes.Cut(args[4:], []byte{0})
	if !found || len(path) == 0 {
		return "", errProcArgs
	}
	return string(path), nil
}
