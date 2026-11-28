package agent

import (
	"context"
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/windows"
)

// pipePrefix starts the name of every user's agent pipe; the user's SID
// follows, so each account has a pipe of its own.
const pipePrefix = `\\.\pipe\save_pwd-agent-`

// pipeEndpoint is where an agent listens and whom each end trusts.
type pipeEndpoint struct {
	name string
	// user is the account the pipe's DACL grants: the current user.
	user *windows.SID
	// peer is the account the other end must run as. It is user, except in
	// tests that fake a peer of another account.
	peer *windows.SID
}

func pipeName(user *windows.SID) string { return pipePrefix + user.String() }

func userEndpoint() (pipeEndpoint, error) {
	user, err := currentUser()
	if err != nil {
		return pipeEndpoint{}, err
	}
	return pipeEndpoint{name: pipeName(user), user: user, peer: user}, nil
}

// SystemClient returns the client of the current user's agent: its named
// pipe, a check that the agent runs as this user, and a detached start.
func SystemClient(env Env) *Client {
	ep, err := userEndpoint()
	if err != nil {
		return unreachableClient(err)
	}
	return pipeClient(ep, detachedStart(env))
}

// unreachableClient fails every operation with err; it stands in when the
// current user cannot be read, so no endpoint can be named.
func unreachableClient(err error) *Client {
	return NewClient(ClientConfig{
		Dial:      func(context.Context) (net.Conn, error) { return nil, err },
		CheckPeer: func(net.Conn) error { return err },
		Start:     func(context.Context) error { return err },
	})
}

func pipeClient(ep pipeEndpoint, start func(context.Context) error) *Client {
	return NewClient(ClientConfig{
		Dial:      func(ctx context.Context) (net.Conn, error) { return dialPipe(ctx, ep.name) },
		CheckPeer: serverRunsAs(ep.peer),
		Start:     start,
	})
}

// Serve runs the current user's agent on its named pipe until it stops (see
// Server.Serve). It fails at once when the pipe already exists.
func Serve(ctx context.Context, env Env) error {
	ep, err := userEndpoint()
	if err != nil {
		return err
	}
	return servePipe(ctx, ep)
}

func servePipe(ctx context.Context, ep pipeEndpoint) error {
	if err := harden(); err != nil {
		return err
	}
	lis, err := listenPipe(ep.name, ep.user)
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
		CheckPeer: clientRunsAs(ep.peer),
		Now:       time.Now,
		Tick:      ticker.C,
		Wipe:      wipe,
	}).Serve(ctx)
}
