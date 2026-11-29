package agent

import (
	"context"
	"net"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// PipeName is the pipe SystemClient and Serve use for the current user.
func PipeName() (string, error) {
	user, err := currentUser()
	if err != nil {
		return "", err
	}
	return pipeName(user), nil
}

// ServePipe is Serve on the pipe name, accepting clients that run as peerSID
// ("" for the current user), so tests use a pipe of their own and can fake a
// client of another user.
func ServePipe(ctx context.Context, name, peerSID string) error {
	ep, err := testEndpoint(name, peerSID)
	if err != nil {
		return err
	}
	return servePipe(ctx, ep, runsExecutable(selfExecutable(os.Executable), peerExecutable))
}

// PipeClient is SystemClient's client for the pipe name, which trusts a
// server running as peerSID ("" for the current user) and starts agents
// with start.
func PipeClient(t testing.TB, name, peerSID string, start func(context.Context) error) *Client {
	t.Helper()
	ep, err := testEndpoint(name, peerSID)
	if err != nil {
		t.Fatalf("pipe endpoint: %v", err)
	}
	return pipeClient(ep, start)
}

// DetachedStart is how SystemClient starts an agent.
func DetachedStart(env Env) func(context.Context) error { return detachedStart(env) }

// ListenPipe is the agent's listener on the pipe name.
func ListenPipe(name string) (net.Listener, error) {
	user, err := currentUser()
	if err != nil {
		return nil, err
	}
	return listenPipe(name, user)
}

// DialPipe is the client's dial of the pipe name.
func DialPipe(ctx context.Context, name string) (net.Conn, error) { return dialPipe(ctx, name) }

func testEndpoint(name, peerSID string) (pipeEndpoint, error) {
	user, err := currentUser()
	if err != nil {
		return pipeEndpoint{}, err
	}
	ep := pipeEndpoint{name: name, user: user, peer: user}
	if peerSID == "" {
		return ep, nil
	}
	ep.peer, err = windows.StringToSid(peerSID)
	return ep, err
}

// ServePipePinnedTo is ServePipe for the current user, but it hands keys
// only to clients running the executable file at self.
func ServePipePinnedTo(ctx context.Context, name, self string) error {
	ep, err := testEndpoint(name, "")
	if err != nil {
		return err
	}
	return servePipe(ctx, ep, runsExecutable(self, peerExecutable))
}
