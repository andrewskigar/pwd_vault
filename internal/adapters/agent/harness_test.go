package agent_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"save_pwd/internal/adapters/agent"
	"save_pwd/internal/app"
)

// t0 is the fake clock's reading when Serve starts.
var t0 = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

// waitLimit bounds every wait on the server so a broken test fails instead of
// hanging; nothing in these tests sleeps for it on the happy path.
const waitLimit = 5 * time.Second

var errPeerMismatch = errors.New("peer runs as another user")

// fakeClock is the injected Now: it only moves when a test sets it.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

// countingConn counts the bytes read from and written to a connection.
type countingConn struct {
	net.Conn
	read    atomic.Int64
	written atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(int64(n))
	return n, err
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "in-memory" }

// pipeListener is a net.Listener whose connections are net.Pipe pairs made
// by Dial. It keeps the server end of every connection, so tests can see how
// many bytes the server read.
type pipeListener struct {
	conns     chan net.Conn
	closed    chan struct{}
	closeOnce func()

	mu       sync.Mutex
	accepted []*countingConn
}

func newPipeListener() *pipeListener {
	closed := make(chan struct{})
	return &pipeListener{
		conns:     make(chan net.Conn),
		closed:    closed,
		closeOnce: sync.OnceFunc(func() { close(closed) }),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.closeOnce()
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

// Dial connects to the listener like a client would: ErrNotRunning once the
// listener is closed, as the real transports report "nothing listens".
func (l *pipeListener) Dial(ctx context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	counted := &countingConn{Conn: server}
	select {
	case l.conns <- counted:
		l.mu.Lock()
		l.accepted = append(l.accepted, counted)
		l.mu.Unlock()
		return client, nil
	case <-l.closed:
	case <-ctx.Done():
	}
	_ = client.Close()
	_ = server.Close()
	return nil, agent.ErrNotRunning
}

func (l *pipeListener) lastAccepted(t *testing.T) *countingConn {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.accepted) == 0 {
		t.Fatal("no connection was accepted")
	}
	return l.accepted[len(l.accepted)-1]
}

// harness runs one Server over a pipeListener with a fake clock, tick and
// wipe channel, and a Client wired to it.
type harness struct {
	t      *testing.T
	clock  *fakeClock
	tick   chan time.Time
	wipe   chan struct{}
	lis    *pipeListener
	server *agent.Server
	client *agent.Client
	cancel context.CancelFunc
	done   chan error

	serverPeerFails atomic.Bool
	clientPeerFails atomic.Bool
	// readerFails makes the key-reader check refuse every get.
	readerFails atomic.Bool
	// lockedPages counts the pages the server asked to lock in RAM.
	lockedPages atomic.Int32
}

type harnessOption func(*harness)

// withReadTimeout replaces the server's 5 s per-connection read deadline.
func withReadTimeout(d time.Duration) harnessOption {
	return func(h *harness) { agent.SetReadTimeout(h.server, d) }
}

func newHarness(t *testing.T, opts ...harnessOption) *harness {
	t.Helper()
	h := &harness{
		t:     t,
		clock: &fakeClock{now: t0},
		tick:  make(chan time.Time),
		wipe:  make(chan struct{}),
		lis:   newPipeListener(),
		done:  make(chan error, 1),
	}
	h.server = agent.NewServer(agent.ServerConfig{
		Listener:  h.lis,
		CheckPeer: h.checkServerPeer,
		CheckKeyReader: func(net.Conn) error {
			if h.readerFails.Load() {
				return errors.New("another executable")
			}
			return nil
		},
		Now:  h.clock.Now,
		Tick: h.tick,
		Wipe: h.wipe,
		LockMemory: func([]byte) error {
			h.lockedPages.Add(1)
			return nil
		},
	})
	h.client = agent.NewClient(agent.ClientConfig{
		Dial:      h.lis.Dial,
		CheckPeer: h.checkClientPeer,
		Start:     func(context.Context) error { return errors.New("the test harness starts no agent") },
	})
	for _, opt := range opts {
		opt(h)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	go func() { h.done <- h.server.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-h.done:
			if err != nil {
				t.Errorf("Serve = %v, want nil", err)
			}
		case <-time.After(waitLimit):
			t.Error("Serve did not return after the test")
		}
	})
	return h
}

func (h *harness) checkServerPeer(net.Conn) error {
	if h.serverPeerFails.Load() {
		return errPeerMismatch
	}
	return nil
}

func (h *harness) checkClientPeer(net.Conn) error {
	if h.clientPeerFails.Load() {
		return errPeerMismatch
	}
	return nil
}

// sendTick delivers a tick and then a second one. The tick channel is
// unbuffered and Serve handles one event at a time, so the second send only
// completes once the first tick has been fully handled. It gives up quietly
// when Serve has returned.
func (h *harness) sendTick() {
	for range 2 {
		select {
		case h.tick <- h.clock.Now():
		case err := <-h.done:
			h.done <- err
			return
		}
	}
}

// waitServe waits for Serve to return and gives its error.
func (h *harness) waitServe() error {
	h.t.Helper()
	select {
	case err := <-h.done:
		h.done <- err
		return err
	case <-time.After(waitLimit):
		h.t.Fatal("Serve did not return")
		return nil
	}
}

// assertServing proves Serve has not returned.
func (h *harness) assertServing() {
	h.t.Helper()
	select {
	case err := <-h.done:
		h.done <- err
		h.t.Fatalf("Serve returned %v, want it still serving", err)
	default:
	}
}

func (h *harness) put(path string, key app.VaultKey, idle, max time.Duration) {
	h.t.Helper()
	if err := h.client.Put(h.t.Context(), path, key, idle, max); err != nil {
		h.t.Fatalf("Put(%q): %v", path, err)
	}
}

// assertKey checks that Get(path) returns a key equal to want.
func (h *harness) assertKey(path string, want app.VaultKey) {
	h.t.Helper()
	got, err := h.client.Get(h.t.Context(), path)
	if err != nil {
		h.t.Fatalf("Get(%q): %v, want the key", path, err)
	}
	if !bytes.Equal(got.Bytes(), want.Bytes()) {
		h.t.Fatalf("Get(%q) returned a different key", path)
	}
}

func (h *harness) assertNoKey(path string) {
	h.t.Helper()
	got, err := h.client.Get(h.t.Context(), path)
	if !errors.Is(err, agent.ErrNoKey) {
		h.t.Fatalf("Get(%q) = (%d bytes, %v), want ErrNoKey", path, len(got.Bytes()), err)
	}
}

// newKey returns a vault key whose bytes are all fill, so each test key is
// easy to tell apart.
func newKey(t *testing.T, fill byte) app.VaultKey {
	t.Helper()
	k, err := app.NewVaultKey(bytes.Repeat([]byte{fill}, app.VaultKeySize))
	if err != nil {
		t.Fatalf("NewVaultKey: %v", err)
	}
	return k
}
