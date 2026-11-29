package agent_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"save_pwd/internal/adapters/agent"
	"save_pwd/internal/app"
)

func TestClientPeerCheckFailureWritesNothing(t *testing.T) {
	ops := []struct {
		name string
		call func(c *agent.Client) error
	}{
		{name: "Put", call: func(c *agent.Client) error {
			return c.Put(context.Background(), vaultA, newKey(t, 0x22), 15*time.Minute, 8*time.Hour)
		}},
		{name: "Get", call: func(c *agent.Client) error {
			_, err := c.Get(context.Background(), vaultA)
			return err
		}},
		{name: "Forget", call: func(c *agent.Client) error { return c.Forget(context.Background(), vaultA) }},
		{name: "Lock", call: func(c *agent.Client) error { return c.Lock(context.Background()) }},
	}
	for _, op := range ops {
		t.Run(op.name, func(t *testing.T) {
			h := newHarness(t)
			key := newKey(t, 0x11)
			h.put(vaultA, key, 15*time.Minute, 8*time.Hour)

			var dialed []*countingConn
			c := agent.NewClient(agent.ClientConfig{
				Dial: func(ctx context.Context) (net.Conn, error) {
					conn, err := h.lis.Dial(ctx)
					if err != nil {
						return nil, err
					}
					counted := &countingConn{Conn: conn}
					dialed = append(dialed, counted)
					return counted, nil
				},
				CheckPeer: func(net.Conn) error { return errPeerMismatch },
				Start:     func(context.Context) error { t.Fatal("Start called"); return nil },
			})

			if err := op.call(c); !errors.Is(err, agent.ErrPeer) {
				t.Fatalf("%s = %v, want ErrPeer", op.name, err)
			}
			if len(dialed) != 1 {
				t.Fatalf("dialed %d times, want 1", len(dialed))
			}
			if n := dialed[0].written.Load(); n != 0 {
				t.Fatalf("%s wrote %d bytes to an endpoint of another user, want 0", op.name, n)
			}
			h.assertServing()
			h.assertKey(vaultA, key)
		})
	}
}

// startingDialer reports ErrNotRunning until Start was called and then
// failsAfterStart more dials, then dials the harness's listener.
type startingDialer struct {
	lis             *pipeListener
	failsAfterStart int32
	started         atomic.Int32
	dials           atomic.Int32
	startedDials    atomic.Int32
}

func (d *startingDialer) Start(context.Context) error {
	d.started.Add(1)
	return nil
}

func (d *startingDialer) Dial(ctx context.Context) (net.Conn, error) {
	d.dials.Add(1)
	if d.started.Load() == 0 {
		return nil, agent.ErrNotRunning
	}
	if d.startedDials.Add(1) <= d.failsAfterStart {
		return nil, agent.ErrNotRunning
	}
	return d.lis.Dial(ctx)
}

func (d *startingDialer) client() *agent.Client {
	return agent.NewClient(agent.ClientConfig{
		Dial:      d.Dial,
		CheckPeer: func(net.Conn) error { return nil },
		Start:     d.Start,
	})
}

// The re-dial tests run in a synctest bubble: the clock is virtual and only
// moves when every goroutine is blocked, so they assert exact times and dial
// counts instead of wall-clock bounds, and take no real time.

func TestPutStartsAgentWhenNoneRuns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t)
		d := &startingDialer{lis: h.lis, failsAfterStart: 3}
		key := newKey(t, 0x11)

		began := time.Now()
		if err := d.client().Put(context.Background(), vaultA, key, 15*time.Minute, 8*time.Hour); err != nil {
			t.Fatalf("Put: %v", err)
		}
		if n := d.started.Load(); n != 1 {
			t.Fatalf("Start called %d times, want 1", n)
		}
		// One dial before Start, three that still find nothing, one that connects.
		if n := d.dials.Load(); n != 5 {
			t.Fatalf("dialed %d times, want 5", n)
		}
		if elapsed, want := time.Since(began), 4*agent.RedialEvery; elapsed != want {
			t.Fatalf("Put took %v, want %v: one re-dial interval per retry", elapsed, want)
		}
		h.assertKey(vaultA, key)
	})
}

func TestPutGivesUpAtTheClientDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &startingDialer{lis: newPipeListener(), failsAfterStart: 1 << 30}
		// Between two re-dials, so the deadline never ties with a tick.
		deadline := 5*agent.RedialEvery + agent.RedialEvery/2
		ctx, cancel := context.WithTimeout(context.Background(), deadline)
		defer cancel()

		began := time.Now()
		err := d.client().Put(ctx, vaultA, newKey(t, 0x11), 15*time.Minute, 8*time.Hour)

		if !errors.Is(err, agent.ErrNotRunning) {
			t.Fatalf("Put = %v, want ErrNotRunning", err)
		}
		if elapsed := time.Since(began); elapsed != deadline {
			t.Fatalf("Put took %v, want exactly the %v deadline", elapsed, deadline)
		}
		if n := d.started.Load(); n != 1 {
			t.Fatalf("Start called %d times, want 1", n)
		}
		// The dial before Start, then one per re-dial before the deadline.
		if n := d.dials.Load(); n != 6 {
			t.Fatalf("dialed %d times, want 6", n)
		}
	})
}

func TestPutGivesUpWhenAStartedAgentNeverAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &startingDialer{lis: newPipeListener(), failsAfterStart: 1 << 30}

		began := time.Now()
		err := d.client().Put(context.Background(), vaultA, newKey(t, 0x11), 15*time.Minute, 8*time.Hour)

		if !errors.Is(err, agent.ErrNotRunning) {
			t.Fatalf("Put = %v, want ErrNotRunning", err)
		}
		if elapsed := time.Since(began); elapsed != agent.StartWait {
			t.Fatalf("Put took %v, want exactly the %v start wait", elapsed, agent.StartWait)
		}
		if n := d.started.Load(); n != 1 {
			t.Fatalf("Start called %d times, want 1", n)
		}
		// The last tick coincides with the start wait's end, and select picks
		// either, so the final re-dial may or may not happen.
		perWait := int32(agent.StartWait / agent.RedialEvery)
		if n := d.dials.Load(); n != perWait && n != perWait+1 {
			t.Fatalf("dialed %d times, want %d or %d", n, perWait, perWait+1)
		}
	})
}

// stoppingAgentDialer is an agent that has decided to stop: its first
// stoppingDials connections are closed unanswered, then it is gone
// (ErrNotRunning) until Start runs, and then the harness's agent answers.
type stoppingAgentDialer struct {
	lis           *pipeListener
	stoppingDials int32
	dials         atomic.Int32
	started       atomic.Int32
	// startedEarly records a Start while the stopping agent still answered
	// dials: that new agent would find the endpoint taken and exit.
	startedEarly atomic.Bool
}

func (d *stoppingAgentDialer) Dial(ctx context.Context) (net.Conn, error) {
	if d.dials.Add(1) <= d.stoppingDials {
		return fakeAgentAnswering(nil)(ctx)
	}
	if d.started.Load() == 0 {
		return nil, agent.ErrNotRunning
	}
	return d.lis.Dial(ctx)
}

func (d *stoppingAgentDialer) Start(context.Context) error {
	if d.dials.Load() <= d.stoppingDials {
		d.startedEarly.Store(true)
	}
	d.started.Add(1)
	return nil
}

func TestPutWaitsOutAStoppingAgentAndStartsANewOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t)
		d := &stoppingAgentDialer{lis: h.lis, stoppingDials: 2}
		c := agent.NewClient(agent.ClientConfig{
			Dial:      d.Dial,
			CheckPeer: func(net.Conn) error { return nil },
			Start:     d.Start,
		})
		key := newKey(t, 0x11)

		if err := c.Put(context.Background(), vaultA, key, 15*time.Minute, 8*time.Hour); err != nil {
			t.Fatalf("Put: %v", err)
		}
		if n := d.started.Load(); n != 1 {
			t.Fatalf("Start called %d times, want 1", n)
		}
		if d.startedEarly.Load() {
			t.Fatal("Start ran while the stopping agent still held the endpoint")
		}
		h.assertKey(vaultA, key)
	})
}

func TestPutReportsStartFailure(t *testing.T) {
	errStart := errors.New("cannot run the executable")
	c := agent.NewClient(agent.ClientConfig{
		Dial:      func(context.Context) (net.Conn, error) { return nil, agent.ErrNotRunning },
		CheckPeer: func(net.Conn) error { return nil },
		Start:     func(context.Context) error { return errStart },
	})
	err := c.Put(context.Background(), vaultA, newKey(t, 0x11), 15*time.Minute, 8*time.Hour)
	if !errors.Is(err, errStart) {
		t.Fatalf("Put = %v, want the start error", err)
	}
}

func TestOtherOperationsNeverStartAnAgent(t *testing.T) {
	var starts atomic.Int32
	c := agent.NewClient(agent.ClientConfig{
		Dial:      func(context.Context) (net.Conn, error) { return nil, agent.ErrNotRunning },
		CheckPeer: func(net.Conn) error { return nil },
		Start: func(context.Context) error {
			starts.Add(1)
			return nil
		},
	})
	ctx := context.Background()

	if _, err := c.Get(ctx, vaultA); !errors.Is(err, agent.ErrNotRunning) {
		t.Fatalf("Get = %v, want ErrNotRunning", err)
	}
	if err := c.Forget(ctx, vaultA); err != nil {
		t.Fatalf("Forget = %v, want nil", err)
	}
	if err := c.Lock(ctx); err != nil {
		t.Fatalf("Lock = %v, want nil", err)
	}
	if n := starts.Load(); n != 0 {
		t.Fatalf("Start called %d times, want 0", n)
	}
}

func TestClientRejectsAnInvalidKeyWithoutDialing(t *testing.T) {
	var dials atomic.Int32
	c := agent.NewClient(agent.ClientConfig{
		Dial: func(context.Context) (net.Conn, error) {
			dials.Add(1)
			return nil, agent.ErrNotRunning
		},
		CheckPeer: func(net.Conn) error { return nil },
		Start:     func(context.Context) error { return nil },
	})
	var zero app.VaultKey
	if err := c.Put(context.Background(), vaultA, zero, time.Minute, time.Hour); err == nil {
		t.Fatal("Put of the zero key succeeded")
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("dialed %d times for an invalid key, want 0", n)
	}
}

// fakeAgentAnswering returns a Dial whose server end reads one request frame
// and answers with answer, then closes.
func fakeAgentAnswering(answer []byte) func(context.Context) (net.Conn, error) {
	return func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			var n [4]byte
			if _, err := io.ReadFull(server, n[:]); err != nil {
				return
			}
			if _, err := io.CopyN(io.Discard, server, int64(binary.BigEndian.Uint32(n[:]))); err != nil {
				return
			}
			_, _ = server.Write(answer)
		}()
		return client, nil
	}
}

func TestClientRejectsGarbledAnswers(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, 32)
	tests := []struct {
		name   string
		answer []byte
	}{
		{name: "closed without an answer", answer: nil},
		{name: "unknown status", answer: frame([]byte{7})},
		{name: "ok without the key", answer: frame([]byte{0})},
		{name: "short key", answer: frame(append([]byte{0}, key[:31]...))},
		{name: "no-key with trailing bytes", answer: frame([]byte{1, 0})},
		{name: "length 0", answer: lengthThen(0, nil)},
		{name: "truncated frame", answer: lengthThen(33, []byte{0, 1, 2})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := agent.NewClient(agent.ClientConfig{
				Dial:      fakeAgentAnswering(tt.answer),
				CheckPeer: func(net.Conn) error { return nil },
				Start:     func(context.Context) error { return nil },
			})
			got, err := c.Get(context.Background(), vaultA)
			if err == nil || errors.Is(err, agent.ErrNoKey) {
				t.Fatalf("Get = (%d bytes, %v), want a protocol error", len(got.Bytes()), err)
			}
		})
	}

	t.Run("a put answered with no-key", func(t *testing.T) {
		c := agent.NewClient(agent.ClientConfig{
			Dial:      fakeAgentAnswering(frame([]byte{1})),
			CheckPeer: func(net.Conn) error { return nil },
			Start:     func(context.Context) error { return nil },
		})
		if err := c.Put(context.Background(), vaultA, newKey(t, 0x11), time.Minute, time.Hour); err == nil {
			t.Fatal("Put answered with no-key succeeded")
		}
	})
}
