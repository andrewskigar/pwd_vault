package agent_test

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"save_pwd/internal/adapters/agent"
)

func assertStatus(t *testing.T, h *harness, path string, wantIdle, wantMax time.Duration) {
	t.Helper()
	idle, max, unlocked, err := h.client.Status(t.Context(), path)
	if err != nil || !unlocked || idle != wantIdle || max != wantMax {
		t.Fatalf("Status(%s) = %v, %v, unlocked %v, %v; want %v, %v, unlocked", path, idle, max, unlocked, err, wantIdle, wantMax)
	}
}

func assertLocked(t *testing.T, h *harness, path string) {
	t.Helper()
	if idle, max, unlocked, err := h.client.Status(t.Context(), path); err != nil || unlocked {
		t.Fatalf("Status(%s) = %v, %v, unlocked %v, %v; want locked with no error", path, idle, max, unlocked, err)
	}
}

func TestStatusTellsTheTimeLeftWithoutRestartingTheIdleTimer(t *testing.T) {
	h := newHarness(t)
	h.put(anchor, newKey(t, 0xA0), 8*time.Hour, 24*time.Hour)
	h.put(vaultA, newKey(t, 0x11), 15*time.Minute, 8*time.Hour)

	assertStatus(t, h, vaultA, 15*time.Minute, 8*time.Hour)

	h.clock.Set(t0.Add(5 * time.Minute))
	assertStatus(t, h, vaultA, 10*time.Minute, 8*time.Hour-5*time.Minute)

	// The status above did not count as a use: the key still goes 15 minutes
	// after the put.
	h.clock.Set(t0.Add(15 * time.Minute))
	assertLocked(t, h, vaultA)
	h.assertNoKey(vaultA)
	assertLocked(t, h, vaultB)
}

func TestStatusCapsTheIdleTimeAtTheMaximum(t *testing.T) {
	h := newHarness(t)
	h.put(vaultA, newKey(t, 0x11), time.Hour, 2*time.Hour)

	// Two uses push the idle deadline to 2h40m, past the 2h maximum.
	h.clock.Set(t0.Add(50 * time.Minute))
	h.assertKey(vaultA, newKey(t, 0x11))
	h.clock.Set(t0.Add(100 * time.Minute))
	h.assertKey(vaultA, newKey(t, 0x11))

	assertStatus(t, h, vaultA, 20*time.Minute, 20*time.Minute)
}

// Status leaks no key, so a client running another executable may ask.
func TestStatusIsOpenToAnyExecutableOfTheUser(t *testing.T) {
	h := newHarness(t)
	h.put(vaultA, newKey(t, 0x11), 15*time.Minute, 8*time.Hour)
	h.readerFails.Store(true)

	assertStatus(t, h, vaultA, 15*time.Minute, 8*time.Hour)
	h.assertNoKey(vaultA)
}

func TestStatusWithNoAgentIsLocked(t *testing.T) {
	c := agent.NewClient(agent.ClientConfig{
		Dial:      func(context.Context) (net.Conn, error) { return nil, agent.ErrNotRunning },
		CheckPeer: func(net.Conn) error { return nil },
		Start:     func(context.Context) error { t.Fatal("Status started an agent"); return nil },
	})
	if _, _, unlocked, err := c.Status(t.Context(), vaultA); err != nil || unlocked {
		t.Fatalf("Status = unlocked %v, %v; want locked, no error", unlocked, err)
	}
}

func statusFrame(idle, max time.Duration) []byte {
	b := binary.BigEndian.AppendUint64([]byte{0}, uint64(idle))
	return frame(binary.BigEndian.AppendUint64(b, uint64(max)))
}

func TestClientRejectsGarbledStatusAnswers(t *testing.T) {
	for _, tt := range []struct {
		name   string
		answer []byte
	}{
		{name: "ok without durations", answer: frame([]byte{0})},
		{name: "one duration", answer: frame(binary.BigEndian.AppendUint64([]byte{0}, uint64(time.Minute)))},
		{name: "idle above max", answer: statusFrame(2*time.Hour, time.Hour)},
		{name: "zero idle", answer: statusFrame(0, time.Hour)},
		{name: "max beyond 24h", answer: statusFrame(time.Hour, 25*time.Hour)},
		{name: "unknown status", answer: frame([]byte{7})},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := agent.NewClient(agent.ClientConfig{
				Dial:      fakeAgentAnswering(tt.answer),
				CheckPeer: func(net.Conn) error { return nil },
				Start:     func(context.Context) error { return nil },
			})
			if idle, max, unlocked, err := c.Status(t.Context(), vaultA); err == nil {
				t.Fatalf("Status = %v, %v, unlocked %v; want a protocol error", idle, max, unlocked)
			}
		})
	}
}
