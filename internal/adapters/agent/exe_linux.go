package agent

import (
	"net"
	"strconv"

	"golang.org/x/sys/unix"
)

// peerExecutable names the executable of the process that connected:
// /proc/<pid>/exe, which os.Stat follows to the file itself, even one
// deleted or replaced since it started.
func peerExecutable(conn net.Conn) (string, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return "", errNotSocket
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return "", err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return "", err
	}
	if credErr != nil {
		return "", credErr
	}
	return "/proc/" + strconv.Itoa(int(cred.Pid)) + "/exe", nil
}
