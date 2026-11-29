package agent

import (
	"context"
	"net"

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
	return servePipe(ctx, ep, runsExecutable(selfExecutable(env.Executable), peerExecutable))
}

// servePipe serves ep, handing keys only to clients checkReader accepts.
func servePipe(ctx context.Context, ep pipeEndpoint, checkReader func(net.Conn) error) error {
	return serveOn(ctx, func() (net.Listener, error) { return listenPipe(ep.name, ep.user) }, clientRunsAs(ep.peer), checkReader)
}
