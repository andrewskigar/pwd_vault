//go:build linux || darwin || freebsd

package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	// runtimeDirVar names the per-login runtime directory, which only its
	// user can enter and which the system empties at logout.
	runtimeDirVar = "XDG_RUNTIME_DIR"
	socketDirName = "save_pwd"
	socketName    = "agent.sock"
)

var (
	errNotSocket = errors.New("the connection is not a unix socket")
	errOtherUser = errors.New("the process at the other end runs as another user")
)

// socketEndpoint is where an agent listens and whom each end trusts.
type socketEndpoint struct {
	dir  string
	path string
	// owner is the uid that must own dir: the current user.
	owner int
	// peerUID is the uid the other end must run as. It is owner, except in
	// tests that fake a peer of another user.
	peerUID int
}

func userEndpoint(env Env) (socketEndpoint, error) {
	dir, err := socketDir(env)
	if err != nil {
		return socketEndpoint{}, err
	}
	uid := os.Getuid()
	return socketEndpoint{dir: dir, path: filepath.Join(dir, socketName), owner: uid, peerUID: uid}, nil
}

// socketDir is save_pwd in the runtime directory when the environment names
// an absolute one, else in the user's config directory. A relative runtime
// directory would depend on the working directory, so client and agent
// could disagree on it.
func socketDir(env Env) (string, error) {
	if runtime, ok := env.LookupEnv(runtimeDirVar); ok && filepath.IsAbs(runtime) {
		return filepath.Join(runtime, socketDirName), nil
	}
	config, err := env.ConfigDir()
	if err != nil {
		return "", fmt.Errorf("find the unlock agent's directory: %w", err)
	}
	return filepath.Join(config, socketDirName), nil
}

// SystemClient returns the client of the current user's agent: its socket,
// a check that the agent runs as this user, and a detached start.
func SystemClient(env Env) *Client {
	ep, err := userEndpoint(env)
	if err != nil {
		return unreachableClient(err)
	}
	return socketClient(ep, detachedStart(env))
}

// unreachableClient fails every operation with err; it stands in when no
// endpoint can be named.
func unreachableClient(err error) *Client {
	return NewClient(ClientConfig{
		Dial:      func(context.Context) (net.Conn, error) { return nil, err },
		CheckPeer: func(net.Conn) error { return err },
		Start:     func(context.Context) error { return err },
	})
}

func socketClient(ep socketEndpoint, start func(context.Context) error) *Client {
	return NewClient(ClientConfig{
		Dial:      func(ctx context.Context) (net.Conn, error) { return dialSocket(ctx, ep) },
		CheckPeer: peerRunsAs(ep.peerUID),
		Start:     start,
	})
}

// Serve runs the current user's agent on its socket until it stops (see
// Server.Serve). It fails at once when an agent already listens there, or
// when the socket's directory is not the user's alone.
func Serve(ctx context.Context, env Env) error {
	ep, err := userEndpoint(env)
	if err != nil {
		return err
	}
	return serveSocket(ctx, ep)
}

func serveSocket(ctx context.Context, ep socketEndpoint) error {
	if err := harden(); err != nil {
		return err
	}
	lis, err := listenSocket(ep)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	wipe, err := wipeEvents(ctx)
	if err != nil {
		_ = lis.Close()
		return fmt.Errorf("watch for session lock and suspend: %w", err)
	}
	ticker := time.NewTicker(sweepEvery)
	defer ticker.Stop()
	return NewServer(ServerConfig{
		Listener:  lis,
		CheckPeer: peerRunsAs(ep.peerUID),
		Now:       time.Now,
		Tick:      ticker.C,
		Wipe:      wipe,
	}).Serve(ctx)
}

// peerRunsAs is the peer check of both ends: the process at the other end
// of the socket runs as uid.
func peerRunsAs(uid int) func(net.Conn) error {
	return func(conn net.Conn) error {
		uc, ok := conn.(*net.UnixConn)
		if !ok {
			return errNotSocket
		}
		peer, err := peerUID(uc)
		if err != nil {
			return fmt.Errorf("identify the process at the other end of the socket: %w", err)
		}
		if peer != uid {
			return errOtherUser
		}
		return nil
	}
}
