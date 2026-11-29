//go:build windows || linux || darwin || freebsd

package agent

import (
	"errors"
	"fmt"
	"net"
	"os"
)

// errOtherExecutable means the client does not run the agent's executable,
// so it gets no key.
var errOtherExecutable = errors.New("the client runs another executable")

// runsExecutable is the agent's key-reader check: the client's executable
// file, which peerExe names, is the file now at self, the agent's own
// executable path. File identity (os.SameFile) is compared at each check, so
// another spelling of the path matches, and so does a save_pwd upgraded in
// place, while a copy elsewhere or any other program does not. With no self
// or no way to find the peer's executable, every client may read.
//
// This is a speed bump, not a boundary: a process running as the same user
// could still start save_pwd and pass it a connection, or simply run
// save_pwd get. It stops the cheap theft of connecting to the endpoint and
// reading the key.
func runsExecutable(self string, peerExe func(net.Conn) (string, error)) func(net.Conn) error {
	if self == "" || peerExe == nil {
		return nil
	}
	return func(conn net.Conn) error {
		peer, err := peerExe(conn)
		if err != nil {
			return fmt.Errorf("find the client's executable: %w", err)
		}
		peerInfo, err := os.Stat(peer)
		if err != nil {
			return fmt.Errorf("stat the client's executable: %w", err)
		}
		selfInfo, err := os.Stat(self)
		if err != nil {
			return fmt.Errorf("stat the agent's executable: %w", err)
		}
		if !os.SameFile(peerInfo, selfInfo) {
			return errOtherExecutable
		}
		return nil
	}
}

// selfExecutable is the agent's executable path for runsExecutable, or ""
// when it cannot be found, which turns the check off rather than refusing
// every key.
func selfExecutable(executable func() (string, error)) string {
	if executable == nil {
		return ""
	}
	path, err := executable()
	if err != nil {
		return ""
	}
	return path
}
