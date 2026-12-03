package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"save_pwd/internal/app"
)

var (
	// ErrNotRunning is what a Dial returns when nothing listens.
	ErrNotRunning = errors.New("no unlock agent is running")
	// ErrNoKey means the agent runs but holds no unexpired key for the vault.
	ErrNoKey = errors.New("the unlock agent holds no key for this vault")
	// ErrPeer means the endpoint failed the peer check; nothing was sent.
	ErrPeer = errors.New("the unlock agent endpoint belongs to another user")
	// ErrUnsupported means this platform has no unlock agent.
	ErrUnsupported = errors.New("the unlock agent is not supported on this platform")

	errUnanswered = errors.New("the unlock agent closed the connection without answering")
)

const (
	// ioTimeout bounds one exchange with the agent when ctx has no earlier
	// deadline.
	ioTimeout = 5 * time.Second
	// A freshly started agent needs a moment before it listens; Put re-dials
	// every redialEvery for up to startWait.
	startWait   = 5 * time.Second
	redialEvery = 50 * time.Millisecond
)

// ClientConfig is everything a Client needs from its platform.
type ClientConfig struct {
	// Dial connects to the agent: ErrNotRunning when nothing listens.
	Dial func(ctx context.Context) (net.Conn, error)
	// CheckPeer returns nil when the agent runs as this user.
	CheckPeer func(net.Conn) error
	// Start launches a detached agent.
	Start func(ctx context.Context) error
}

// Client talks to the agent. It has the method set of cli.Agent.
type Client struct {
	dial      func(ctx context.Context) (net.Conn, error)
	checkPeer func(net.Conn) error
	start     func(ctx context.Context) error
}

// NewClient returns a client that reaches the agent through cfg.
func NewClient(cfg ClientConfig) *Client {
	return &Client{dial: cfg.Dial, checkPeer: cfg.CheckPeer, start: cfg.Start}
}

// Put hands the agent vault's key with its idle timeout and maximum
// lifetime, starting an agent when none runs. It copies the key's bytes and
// leaves key itself untouched.
func (c *Client) Put(ctx context.Context, vault string, key app.VaultKey, idle, max time.Duration) error {
	if len(key.Bytes()) != app.VaultKeySize {
		return app.ErrInvalidVaultKey
	}
	req, err := encodePut(vault, key.Bytes(), idle, max)
	if err != nil {
		return err
	}
	defer clear(req)
	resp, err := c.sendStarting(ctx, req)
	if err != nil {
		return err
	}
	return decodeOK(resp)
}

// Get returns a new buffer holding vault's key, which the caller wipes, and
// restarts its idle timer: ErrNoKey when the agent holds none, ErrNotRunning
// when no agent runs. It never starts an agent.
func (c *Client) Get(ctx context.Context, vault string) (app.VaultKey, error) {
	req, err := encodePathRequest(opGet, vault)
	if err != nil {
		return app.VaultKey{}, err
	}
	resp, err := c.send(ctx, req)
	if err != nil {
		return app.VaultKey{}, err
	}
	defer clear(resp)
	return decodeKey(resp)
}

// Forget wipes vault's key; no agent or no key is not an error.
func (c *Client) Forget(ctx context.Context, vault string) error {
	req, err := encodePathRequest(opForget, vault)
	if err != nil {
		return err
	}
	return c.sendUnlessNotRunning(ctx, req)
}

// Status reports whether the agent holds vault's key and, if so, how long
// until it locks: idleLeft unless a command uses it first, maxLeft at the
// latest. No agent running, or no key for vault, is unlocked false with no
// error. It does not restart the idle timer and never starts an agent.
func (c *Client) Status(ctx context.Context, vault string) (idleLeft, maxLeft time.Duration, unlocked bool, err error) {
	req, err := encodePathRequest(opStatus, vault)
	if err != nil {
		return 0, 0, false, err
	}
	resp, err := c.send(ctx, req)
	// A stopping agent closes connections unanswered: it holds nothing.
	if agentAbsent(err) {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	defer clear(resp)
	idleLeft, maxLeft, err = decodeStatus(resp)
	if errors.Is(err, ErrNoKey) {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	return idleLeft, maxLeft, true, nil
}

// Lock wipes every key and stops the agent; no agent is not an error.
func (c *Client) Lock(ctx context.Context) error {
	return c.sendUnlessNotRunning(ctx, encodeLock())
}

func (c *Client) sendUnlessNotRunning(ctx context.Context, req []byte) error {
	resp, err := c.send(ctx, req)
	if errors.Is(err, ErrNotRunning) {
		return nil
	}
	if err != nil {
		return err
	}
	return decodeOK(resp)
}

// connect dials the agent and checks that it runs as this user before
// anything is written, so a squatter on the endpoint receives nothing.
func (c *Client) connect(ctx context.Context) (net.Conn, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.checkPeer(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %w", ErrPeer, err)
	}
	return conn, nil
}

// send connects, sends req and returns the answer, which the caller wipes.
func (c *Client) send(ctx context.Context, req []byte) ([]byte, error) {
	conn, err := c.connect(ctx)
	if err != nil {
		return nil, err
	}
	return exchange(ctx, conn, req)
}

// sendStarting is send, but when no agent runs it starts one and resends
// until the new agent answers. An agent that has decided to stop closes
// connections unanswered until it is gone, and a new agent cannot listen
// before then; so the start waits until the old agent no longer answers
// dials, and runs again if a stopping agent shows up after it.
func (c *Client) sendStarting(ctx context.Context, req []byte) ([]byte, error) {
	resp, err := c.send(ctx, req)
	if !agentAbsent(err) {
		return resp, err
	}
	ctx, cancel := context.WithTimeout(ctx, startWait)
	defer cancel()
	ticker := time.NewTicker(redialEvery)
	defer ticker.Stop()
	started := false
	for {
		if errors.Is(err, errUnanswered) {
			started = false
		} else if !started {
			if err := c.start(ctx); err != nil {
				return nil, fmt.Errorf("start the unlock agent: %w", err)
			}
			started = true
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("no unlock agent answered in time: %w", ErrNotRunning)
		case <-ticker.C:
		}
		resp, err = c.send(ctx, req)
		if !agentAbsent(err) {
			return resp, err
		}
	}
}

// agentAbsent reports whether err means no agent can take a request now:
// none runs, or the one running is stopping.
func agentAbsent(err error) bool {
	return errors.Is(err, ErrNotRunning) || errors.Is(err, errUnanswered)
}

// exchange sends one request on conn, reads the answer and closes conn. The
// caller wipes the answer. A connection closed before any answer byte gives
// errUnanswered: the agent is stopping, or it refused this client.
func exchange(ctx context.Context, conn net.Conn, req []byte) ([]byte, error) {
	defer conn.Close()
	stopClosing := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClosing()

	deadline := time.Now().Add(ioTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("set the unlock agent deadline: %w", err)
	}
	if err := writeFrame(conn, req); err != nil {
		return nil, fmt.Errorf("send to the unlock agent: %w", err)
	}
	resp, err := readFrame(conn)
	if errors.Is(err, io.EOF) {
		return nil, errUnanswered
	}
	if err != nil {
		return nil, fmt.Errorf("read the unlock agent's answer: %w", err)
	}
	return resp, nil
}
