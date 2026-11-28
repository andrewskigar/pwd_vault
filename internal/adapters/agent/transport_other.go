//go:build !windows && !linux && !darwin && !freebsd

package agent

import (
	"context"
	"fmt"
	"net"
)

// errNoAgentHere is what dialing reports on this platform: no agent runs,
// and none can, so Forget and Lock succeed and Get and Put fail.
var errNoAgentHere = fmt.Errorf("%w: %w", ErrUnsupported, ErrNotRunning)

// SystemClient returns a client that reaches no agent: Put and Get return
// ErrUnsupported, Forget and Lock return nil, so every command falls back to
// the master-password prompt.
func SystemClient(env Env) *Client {
	return NewClient(ClientConfig{
		Dial:      func(context.Context) (net.Conn, error) { return nil, errNoAgentHere },
		CheckPeer: func(net.Conn) error { return ErrUnsupported },
		Start:     func(context.Context) error { return ErrUnsupported },
	})
}

// Serve returns ErrUnsupported: this platform has no agent.
func Serve(ctx context.Context, env Env) error {
	return ErrUnsupported
}
