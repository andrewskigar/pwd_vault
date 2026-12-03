package agent

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"
)

const (
	// readTimeout bounds each connection, so a client that stalls cannot hold
	// a goroutine and a connection for long.
	readTimeout = 5 * time.Second
	// startGrace is how long an agent waits for its first key: one started by
	// an unlock that then failed must not linger.
	startGrace = 10 * time.Second
)

// ServerConfig is everything a Server needs from its platform.
type ServerConfig struct {
	Listener net.Listener
	// CheckPeer returns nil when the client runs as this user.
	CheckPeer func(net.Conn) error
	// CheckKeyReader returns nil when the client may read a key: it runs the
	// agent's own executable. Only get is checked, since put, forget, lock and
	// status cannot leak a key; a refused get is answered "no key". nil allows all.
	CheckKeyReader func(net.Conn) error
	Now            func() time.Time
	// Tick triggers a sweep of expired keys; production uses a 1 s ticker.
	Tick <-chan time.Time
	// Wipe delivers the platform's lock and suspend events; nil when none.
	Wipe <-chan struct{}
	// LockMemory keeps the pages that hold keys in RAM; nil means the
	// platform's mlock or VirtualLock (lockMemory). Locked pages count against
	// a per-process quota, so tests that start many servers pass their own.
	LockMemory func([]byte) error
}

// Server is the agent: it holds vault keys in memory and answers clients.
type Server struct {
	listener    net.Listener
	checkPeer   func(net.Conn) error
	checkReader func(net.Conn) error
	now         func() time.Time
	tick        <-chan time.Time
	wipe        <-chan struct{}
	readTimeout time.Duration

	// stop is signalled by a connection whose request ended the agent: a
	// lock, or the last key forgotten or expired on a get.
	stop chan struct{}

	mu   sync.Mutex
	ring keyring
	// closed is set once the agent has decided to stop; later requests get
	// no answer, so no key is accepted that is about to be wiped.
	closed bool
}

// NewServer returns an agent that serves cfg.Listener once Serve runs.
func NewServer(cfg ServerConfig) *Server {
	lock := cfg.LockMemory
	if lock == nil {
		lock = lockMemory
	}
	return &Server{
		listener:    cfg.Listener,
		checkPeer:   cfg.CheckPeer,
		checkReader: cfg.CheckKeyReader,
		now:         cfg.Now,
		tick:        cfg.Tick,
		wipe:        cfg.Wipe,
		readTimeout: readTimeout,
		stop:        make(chan struct{}, 1),
		ring:        newKeyring(lock),
	}
}

// Serve handles connections until the agent holds no key after having held
// one, a lock request, a Wipe event, no key within 10 s of start, or ctx is
// done. Every return wipes all keys and closes the listener. It returns a
// listener error, else nil.
func (s *Server) Serve(ctx context.Context) error {
	start := s.now()
	connCtx, cancelConns := context.WithCancel(ctx)
	var wg sync.WaitGroup
	acceptErr := make(chan error, 1)
	wg.Go(func() {
		s.acceptLoop(connCtx, &wg, acceptErr)
	})

	err := s.run(ctx, start, acceptErr)

	s.shutdown()
	cancelConns()
	_ = s.listener.Close()
	wg.Wait()
	return err
}

func (s *Server) run(ctx context.Context, start time.Time, acceptErr <-chan error) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-acceptErr:
			return fmt.Errorf("accept an agent connection: %w", err)
		case <-s.stop:
			return nil
		case <-s.wipe:
			return nil
		case <-s.tick:
			if s.sweep(start) {
				return nil
			}
		}
	}
}

// sweep drops expired keys and reports whether the agent should stop: its
// keys are all gone, or it never got one within the start grace.
func (s *Server) sweep(start time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.ring.sweep(now)
	unused := !s.ring.held && !now.Before(start.Add(startGrace))
	if s.ring.drained() || unused {
		s.closed = true
	}
	return s.closed
}

func (s *Server) shutdown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.ring.wipeAll()
}

// acceptLoop hands each connection to its own goroutine until the listener
// fails, which Serve's shutdown also causes by closing it.
func (s *Server) acceptLoop(ctx context.Context, wg *sync.WaitGroup, acceptErr chan<- error) {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		wg.Go(func() {
			s.serveConn(ctx, conn)
		})
	}
}

// serveConn answers one request. Any failure (a peer of another user, a
// malformed or late request) closes the connection with no answer.
func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	stopClosing := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClosing()

	if err := s.checkPeer(conn); err != nil {
		return
	}
	if err := conn.SetDeadline(time.Now().Add(s.readTimeout)); err != nil {
		return
	}
	body, err := readFrame(conn)
	if err != nil {
		return
	}
	req, err := decodeRequest(body)
	clear(body)
	if err != nil {
		return
	}
	mayRead := req.op != opGet || s.checkReader == nil || s.checkReader(conn) == nil
	resp, stop, ok := s.apply(req, mayRead)
	if !ok {
		return
	}
	_ = writeFrame(conn, resp)
	clear(resp)
	if stop {
		s.signalStop()
	}
}

// apply runs req against the keyring and returns the answer, whether the
// agent must now stop, and false when the agent is already stopping and
// the request gets no answer. A get with mayRead false is answered "no key"
// without touching the keyring. It takes ownership of req.key.
func (s *Server) apply(req request, mayRead bool) (resp []byte, stop, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		clear(req.key)
		return nil, false, false
	}
	now := s.now()
	switch req.op {
	case opPut:
		s.ring.put(req.path, req.key, req.idle, req.max, now)
		resp = statusResponse(statusOK)
	case opGet:
		resp = statusResponse(statusNoKey)
		if !mayRead {
			break
		}
		if key, found := s.ring.get(req.path, now); found {
			resp = keyResponse(key)
		}
	case opForget:
		s.ring.forget(req.path)
		resp = statusResponse(statusOK)
	case opStatus:
		resp = statusResponse(statusNoKey)
		if idleLeft, maxLeft, found := s.ring.status(req.path, now); found {
			resp = statusAnswer(idleLeft, maxLeft)
		}
	case opLock:
		s.ring.wipeAll()
		s.closed = true
		return statusResponse(statusOK), true, true
	default:
		// decodeRequest returns only the ops above.
		return nil, false, false
	}
	if s.ring.drained() {
		s.closed = true
	}
	return resp, s.closed, true
}

func (s *Server) signalStop() {
	select {
	case s.stop <- struct{}{}:
	default:
	}
}
