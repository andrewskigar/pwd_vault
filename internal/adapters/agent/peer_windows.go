package agent

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/windows"
)

var (
	errNotPipe   = errors.New("the connection is not a named pipe")
	errOtherUser = errors.New("the process at the other end runs as another user")
)

// currentUser is the user SID of this process's token.
func currentUser() (*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("read the current user: %w", err)
	}
	return tu.User.Sid, nil
}

// serverRunsAs is the client's peer check: the process serving the pipe
// runs as user.
func serverRunsAs(user *windows.SID) func(net.Conn) error {
	return func(conn net.Conn) error {
		return peerRunsAs(conn, user, windows.GetNamedPipeServerProcessId)
	}
}

// clientRunsAs is the agent's peer check: the process that opened the pipe
// runs as user.
func clientRunsAs(user *windows.SID) func(net.Conn) error {
	return func(conn net.Conn) error {
		return peerRunsAs(conn, user, windows.GetNamedPipeClientProcessId)
	}
}

func peerRunsAs(conn net.Conn, user *windows.SID, peerProcessID func(windows.Handle, *uint32) error) error {
	pc, ok := conn.(*pipeConn)
	if !ok {
		return errNotPipe
	}
	var pid uint32
	if err := peerProcessID(pc.handle, &pid); err != nil {
		return fmt.Errorf("identify the process at the other end of the pipe: %w", err)
	}
	return processRunsAs(pid, user)
}

func processRunsAs(pid uint32, user *windows.SID) error {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Errorf("open process %d: %w", pid, err)
	}
	defer func() { _ = windows.CloseHandle(process) }()
	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		return fmt.Errorf("open the token of process %d: %w", pid, err)
	}
	defer token.Close()
	tu, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("read the user of process %d: %w", pid, err)
	}
	if !windows.EqualSid(tu.User.Sid, user) {
		return errOtherUser
	}
	return nil
}
