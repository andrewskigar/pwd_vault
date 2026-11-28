package agent

import (
	"context"
	"errors"
	"fmt"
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
	conn, err := c.connectStarting(ctx)
	if err != nil {
		return err
	}
	resp, err := exchange(ctx, conn, req)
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
	conn, err := c.connect(ctx)
	if err != nil {
		return app.VaultKey{}, err
	}
	resp, err := exchange(ctx, conn, req)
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

// Lock wipes every key and stops the agent; no agent is not an error.
func (c *Client) Lock(ctx context.Context) error {
	return c.sendUnlessNotRunning(ctx, encodeLock())
}

func (c *Client) sendUnlessNotRunning(ctx context.Context, req []byte) error {
	conn, err := c.connect(ctx)
	if errors.Is(err, ErrNotRunning) {
		return nil
	}
	if err != nil {
		return err
	}
	resp, err := exchange(ctx, conn, req)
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

// connectStarting is connect, but when no agent runs it starts one and
// waits for it to listen.
func (c *Client) connectStarting(ctx context.Context) (net.Conn, error) {
	conn, err := c.connect(ctx)
	if !errors.Is(err, ErrNotRunning) {
		return conn, err
	}
	if err := c.start(ctx); err != nil {
		return nil, fmt.Errorf("start the unlock agent: %w", err)
	}
	return c.awaitStarted(ctx)
}

func (c *Client) awaitStarted(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, startWait)
	defer cancel()
	ticker := time.NewTicker(redialEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("the started unlock agent did not answer in time: %w", ErrNotRunning)
		case <-ticker.C:
		}
		conn, err := c.connect(ctx)
		if !errors.Is(err, ErrNotRunning) {
			return conn, err
		}
	}
}

// exchange sends one request on conn, reads the answer and closes conn. The
// caller wipes the answer.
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
	if err != nil {
		return nil, fmt.Errorf("read the unlock agent's answer: %w", err)
	}
	return resp, nil
}
