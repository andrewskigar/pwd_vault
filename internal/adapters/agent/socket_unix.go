//go:build linux || darwin || freebsd

package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	dirMode    fs.FileMode = 0o700
	socketMode fs.FileMode = 0o600
	// staleProbeWait bounds the dial that tells a live agent from a stale
	// socket.
	staleProbeWait = time.Second
)

var (
	errNotDir       = errors.New("the unlock agent's directory is not a directory")
	errForeignDir   = errors.New("the unlock agent's directory belongs to another user")
	errExposedDir   = errors.New("the unlock agent's directory is open to other users")
	errAgentRunning = errors.New("an unlock agent already listens on the socket")
)

// listenSocket listens on ep's socket, which only its owner can reach: the
// directory is the owner's alone and the socket is chmodded to 0600. A
// socket no agent listens on is replaced; a live one makes it fail.
func listenSocket(ep socketEndpoint) (*net.UnixListener, error) {
	if err := ensureDir(ep.dir, ep.owner); err != nil {
		return nil, err
	}
	if err := removeStale(ep.path); err != nil {
		return nil, err
	}
	lis, err := net.ListenUnix("unix", &net.UnixAddr{Name: ep.path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listen on the unlock agent's socket: %w", err)
	}
	// The umask decided the mode bind gave the socket; set it explicitly.
	if err := os.Chmod(ep.path, socketMode); err != nil {
		_ = lis.Close()
		return nil, fmt.Errorf("restrict the unlock agent's socket: %w", err)
	}
	return lis, nil
}

// dialSocket connects to ep's socket: ErrNotRunning when nothing listens.
// It fails closed, without dialing, when the directory is not the owner's
// alone, since another user could then have put the socket there.
func dialSocket(ctx context.Context, ep socketEndpoint) (net.Conn, error) {
	if err := checkDir(ep.dir, ep.owner); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotRunning
		}
		return nil, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", ep.path)
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
		return nil, ErrNotRunning
	}
	if err != nil {
		return nil, fmt.Errorf("connect to the unlock agent: %w", err)
	}
	return conn, nil
}

// ensureDir creates dir with mode 0700, and its parents if needed, then
// checks it. An existing dir is checked but never repaired.
func ensureDir(dir string, owner int) error {
	if err := os.MkdirAll(filepath.Dir(dir), dirMode); err != nil {
		return fmt.Errorf("create the unlock agent's directory: %w", err)
	}
	err := os.Mkdir(dir, dirMode)
	switch {
	case err == nil:
		// The umask may have narrowed the mode, even below what the agent
		// needs to create its socket; set it explicitly.
		if err := os.Chmod(dir, dirMode); err != nil {
			return fmt.Errorf("restrict the unlock agent's directory: %w", err)
		}
	case !errors.Is(err, fs.ErrExist):
		return fmt.Errorf("create the unlock agent's directory: %w", err)
	}
	return checkDir(dir, owner)
}

// checkDir fails unless dir is a directory, not a symlink, owned by owner,
// with no permission bit for its group or others.
func checkDir(dir string, owner int) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("check the unlock agent's directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s: %w", dir, errNotDir)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != owner {
		return fmt.Errorf("%s: %w", dir, errForeignDir)
	}
	if info.Mode().Perm()&^dirMode != 0 {
		return fmt.Errorf("%s has mode %#o: %w", dir, info.Mode().Perm(), errExposedDir)
	}
	return nil
}

// removeStale removes a socket at path that refuses connections, which an
// agent that crashed leaves behind. A socket that accepts one belongs to a
// running agent and is left alone.
func removeStale(path string) error {
	conn, err := net.DialTimeout("unix", path, staleProbeWait)
	switch {
	case err == nil:
		_ = conn.Close()
		return fmt.Errorf("%s: %w", path, errAgentRunning)
	case errors.Is(err, syscall.ENOENT):
		return nil
	case errors.Is(err, syscall.ECONNREFUSED):
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove a stale unlock agent socket: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("check for a running unlock agent: %w", err)
	}
}
