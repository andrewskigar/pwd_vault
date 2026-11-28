package agent_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"

	"save_pwd/internal/adapters/agent"
)

// The wire format, written out here from the spec rather than taken from the
// package, so these tests check the protocol and not the package's encoder.
const (
	opPut    = 1
	opGet    = 2
	opForget = 3
	opLock   = 4
)

func frame(body []byte) []byte {
	return lengthThen(uint32(len(body)), body)
}

func lengthThen(n uint32, body []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, n), body...)
}

func pathBody(op byte, path string) []byte {
	b := binary.BigEndian.AppendUint16([]byte{op}, uint16(len(path)))
	return append(b, path...)
}

func putBody(path string, key []byte, idle, max time.Duration) []byte {
	b := append(pathBody(opPut, path), key...)
	b = binary.BigEndian.AppendUint64(b, uint64(idle))
	return binary.BigEndian.AppendUint64(b, uint64(max))
}

func TestWireFormatMatchesSpec(t *testing.T) {
	h := newHarness(t)
	key := bytes.Repeat([]byte{0x5A}, 32)
	raw := frame(putBody(vaultA, key, 15*time.Minute, 8*time.Hour))

	if got := exchangeRaw(t, h, raw); !bytes.Equal(got, frame([]byte{0})) {
		t.Fatalf("put answer = %x, want an ok frame", got)
	}
	got := exchangeRaw(t, h, frame(pathBody(opGet, vaultA)))
	if want := frame(append([]byte{0}, key...)); !bytes.Equal(got, want) {
		t.Fatalf("get answer = %x, want %x", got, want)
	}
	if got := exchangeRaw(t, h, frame(pathBody(opGet, vaultB))); !bytes.Equal(got, frame([]byte{1})) {
		t.Fatalf("get of another vault = %x, want a no-key frame", got)
	}
}

// exchangeRaw sends raw on a new connection and returns every byte the
// server answers before it closes the connection.
func exchangeRaw(t *testing.T, h *harness, raw []byte) []byte {
	t.Helper()
	conn, err := h.lis.Dial(context.Background())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(waitLimit)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	// The server may close before it has read everything, which fails the
	// write; only what comes back matters.
	go func() { _, _ = conn.Write(raw) }()
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read the answer: %v", err)
	}
	return got
}

func TestMalformedRequestClosesOnlyThatConnection(t *testing.T) {
	other := bytes.Repeat([]byte{0x99}, 32)
	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "length 0", raw: lengthThen(0, nil)},
		{name: "length 4097", raw: lengthThen(4097, nil)},
		{name: "length 0xFFFFFFFF", raw: lengthThen(0xFFFFFFFF, nil)},
		{name: "truncated frame", raw: lengthThen(20, pathBody(opGet, "C:"))},
		{name: "unknown op", raw: frame(pathBody(9, vaultA))},
		{name: "op 0", raw: frame(pathBody(0, vaultA))},
		{name: "trailing bytes after a get", raw: frame(append(pathBody(opGet, vaultA), 0))},
		{name: "trailing bytes after a lock", raw: frame([]byte{opLock, 0})},
		{name: "path shorter than its length", raw: frame(pathBody(opForget, vaultA)[:10])},
		{name: "empty path", raw: frame(pathBody(opForget, ""))},
		{name: "path not UTF-8", raw: frame(pathBody(opForget, "C:\\\xff.db"))},
		{name: "put with a 31-byte key", raw: frame(putBody(vaultA, other[:31], time.Minute, time.Hour))},
		{name: "put with a 33-byte key", raw: frame(putBody(vaultA, append(other, 0), time.Minute, time.Hour))},
		{name: "put with idle 0", raw: frame(putBody(vaultA, other, 0, time.Hour))},
		{name: "put with negative idle", raw: frame(putBody(vaultA, other, -time.Minute, time.Hour))},
		{name: "put with idle over 8h", raw: frame(putBody(vaultA, other, 8*time.Hour+time.Nanosecond, 24*time.Hour))},
		{name: "put with max 0", raw: frame(putBody(vaultA, other, 0, 0))},
		{name: "put with max over 24h", raw: frame(putBody(vaultA, other, time.Hour, 24*time.Hour+time.Nanosecond))},
		{name: "put with idle above max", raw: frame(putBody(vaultA, other, 2*time.Hour, time.Hour))},
		{name: "nothing sent until the read deadline", raw: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, withReadTimeout(100*time.Millisecond))
			key := newKey(t, 0x11)
			h.put(vaultA, key, 15*time.Minute, 8*time.Hour)

			if got := exchangeRaw(t, h, tt.raw); len(got) != 0 {
				t.Fatalf("server answered %x, want no response", got)
			}

			h.assertServing()
			h.assertKey(vaultA, key)
		})
	}
}

// The limits themselves are valid: the boundaries of each range are accepted.
func TestPutAcceptsBoundaryDurations(t *testing.T) {
	tests := []struct {
		name      string
		idle, max time.Duration
	}{
		{name: "smallest", idle: time.Nanosecond, max: time.Nanosecond},
		{name: "idle 8h, max 24h", idle: 8 * time.Hour, max: 24 * time.Hour},
		{name: "idle equals max", idle: time.Hour, max: time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			key := newKey(t, 0x33)
			h.put(anchor, newKey(t, 0xA0), 8*time.Hour, 24*time.Hour)

			if err := h.client.Put(context.Background(), vaultA, key, tt.idle, tt.max); err != nil {
				t.Fatalf("Put: %v", err)
			}
		})
	}
}

func TestServerPeerCheckFailureReadsNothing(t *testing.T) {
	h := newHarness(t)
	key := newKey(t, 0x11)
	h.put(vaultA, key, 15*time.Minute, 8*time.Hour)

	h.serverPeerFails.Store(true)
	err := h.client.Put(context.Background(), vaultA, newKey(t, 0x22), 15*time.Minute, 8*time.Hour)
	if err == nil {
		t.Fatal("Put to a server that refused the peer succeeded")
	}
	if n := h.lis.lastAccepted(t).read.Load(); n != 0 {
		t.Fatalf("server read %d bytes from a refused peer, want 0", n)
	}
	if _, err := h.client.Get(context.Background(), vaultA); err == nil || errors.Is(err, agent.ErrNoKey) {
		t.Fatalf("Get from a server that refused the peer = %v, want a transport error", err)
	}

	h.serverPeerFails.Store(false)
	h.assertKey(vaultA, key)
}
