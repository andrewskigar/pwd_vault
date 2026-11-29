//go:build linux || darwin || freebsd

package agent

import (
	"context"
	"os"
	"testing"
)

// SocketPath is the socket SystemClient and Serve use under env.
func SocketPath(env Env) (string, error) {
	ep, err := userEndpoint(env)
	if err != nil {
		return "", err
	}
	return ep.path, nil
}

// ServeAs is Serve, but it accepts only clients that run as peerUID, so a
// test can fake a client of another user.
func ServeAs(ctx context.Context, env Env, peerUID int) error {
	ep, err := userEndpoint(env)
	if err != nil {
		return err
	}
	ep.peerUID = peerUID
	return serveSocket(ctx, ep, runsExecutable(selfExecutable(os.Executable), peerExecutable))
}

// ClientAs is SystemClient, but it trusts only a server that runs as
// peerUID and starts agents with start.
func ClientAs(t testing.TB, env Env, peerUID int, start func(context.Context) error) *Client {
	t.Helper()
	ep, err := userEndpoint(env)
	if err != nil {
		t.Fatalf("socket endpoint: %v", err)
	}
	ep.peerUID = peerUID
	return socketClient(ep, start)
}
