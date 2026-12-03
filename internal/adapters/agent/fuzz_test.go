package agent

import (
	"bytes"
	"testing"
	"time"
	"unicode/utf8"

	"save_pwd/internal/app"
)

// The agent parses whatever a same-user process writes to its socket or pipe,
// and the client parses whatever answers on that name. These targets check
// both decoders are total and canonical: they never panic, and anything they
// accept is exactly what the encoder would have written, so no two byte
// strings mean the same request.

// FuzzReadFrame checks the framing layer: a frame it accepts is within the
// size bounds and re-encodes to exactly the bytes it consumed.
func FuzzReadFrame(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 1, byte(opLock)})
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0, 0, 0x10, 0x01})
	f.Add([]byte{0, 0, 0, 5, 1, 2})

	f.Fuzz(func(t *testing.T, stream []byte) {
		r := bytes.NewReader(stream)
		body, err := readFrame(r)
		if err != nil {
			if body != nil {
				t.Fatalf("failed read returned a body")
			}
			return
		}
		if len(body) == 0 || len(body) > maxFrame {
			t.Fatalf("accepted a %d-byte frame", len(body))
		}
		consumed := len(stream) - r.Len()
		if consumed != frameHeaderSize+len(body) {
			t.Fatalf("consumed %d bytes for a %d-byte body", consumed, len(body))
		}
		var out bytes.Buffer
		if err := writeFrame(&out, body); err != nil {
			t.Fatalf("writeFrame rejected an accepted body: %v", err)
		}
		if !bytes.Equal(out.Bytes(), stream[:consumed]) {
			t.Fatalf("frame does not round-trip")
		}
	})
}

func putSeed(path string, idle, max time.Duration) []byte {
	b, err := encodePut(path, bytes.Repeat([]byte{7}, app.VaultKeySize), idle, max)
	if err != nil {
		panic(err)
	}
	return b
}

// FuzzDecodeRequest checks the agent's request parser: an accepted request
// satisfies every rule the agent relies on and re-encodes byte for byte.
func FuzzDecodeRequest(f *testing.F) {
	f.Add([]byte{})
	f.Add(encodeLock())
	get, _ := encodePathRequest(opGet, `C:\vault.db`)
	f.Add(get)
	forget, _ := encodePathRequest(opForget, "/home/u/vault.db")
	f.Add(forget)
	status, _ := encodePathRequest(opStatus, "/home/u/vault.db")
	f.Add(status)
	f.Add(putSeed("/v", 15*time.Minute, 8*time.Hour))
	f.Add(putSeed("/v", app.MaxUnlockIdle, app.MaxUnlockLifetime))
	f.Add([]byte{byte(opGet), 0, 2, 0xff, 0xfe})
	f.Add([]byte{0x09})

	f.Fuzz(func(t *testing.T, body []byte) {
		req, err := decodeRequest(body)
		if err != nil {
			return
		}
		var again []byte
		switch req.op {
		case opLock:
			again = encodeLock()
		case opGet, opForget, opStatus:
			again, err = encodePathRequest(req.op, req.path)
		case opPut:
			if len(req.key) != app.VaultKeySize {
				t.Fatalf("put key is %d bytes", len(req.key))
			}
			if !validDurations(req.idle, req.max) {
				t.Fatalf("put accepted idle %v, max %v", req.idle, req.max)
			}
			if &req.key[0] == &body[len(body)-app.VaultKeySize-2*durationSize] {
				t.Fatalf("put key aliases the frame buffer, which is wiped separately")
			}
			again, err = encodePut(req.path, req.key, req.idle, req.max)
		default:
			t.Fatalf("accepted unknown op %d", req.op)
		}
		if err != nil {
			t.Fatalf("encoder rejected an accepted request: %v", err)
		}
		if req.op != opLock && (req.path == "" || !utf8.ValidString(req.path)) {
			t.Fatalf("accepted path %q", req.path)
		}
		if !bytes.Equal(again, body) {
			t.Fatalf("request does not round-trip:\n got  %x\n want %x", again, body)
		}
	})
}

// FuzzDecodeAnswer checks the client's answer parsers, which read whatever
// process answers on the agent's name before the peer check has a say in
// what it sends.
func FuzzDecodeAnswer(f *testing.F) {
	f.Add([]byte{})
	f.Add(statusResponse(statusOK))
	f.Add(statusResponse(statusNoKey))
	f.Add(keyResponse(bytes.Repeat([]byte{1}, app.VaultKeySize)))
	f.Add(keyResponse(make([]byte, app.VaultKeySize-1)))
	f.Add(statusAnswer(15*time.Minute, 8*time.Hour))
	f.Add(statusAnswer(9*time.Hour, 8*time.Hour))

	f.Fuzz(func(t *testing.T, body []byte) {
		if err := decodeOK(body); err == nil && !bytes.Equal(body, statusResponse(statusOK)) {
			t.Fatalf("decodeOK accepted %x", body)
		}
		if idleLeft, maxLeft, err := decodeStatus(body); err == nil {
			if !validDurations(idleLeft, maxLeft) {
				t.Fatalf("decodeStatus accepted idle %v, max %v", idleLeft, maxLeft)
			}
			if !bytes.Equal(statusAnswer(idleLeft, maxLeft), body) {
				t.Fatalf("status answer does not round-trip")
			}
		}
		key, err := decodeKey(body)
		if err != nil {
			return
		}
		if len(key.Bytes()) != app.VaultKeySize {
			t.Fatalf("decodeKey returned a %d-byte key", len(key.Bytes()))
		}
		if !bytes.Equal(keyResponse(key.Bytes()), body) {
			t.Fatalf("key answer does not round-trip")
		}
		if &key.Bytes()[0] == &body[1] {
			t.Fatalf("key aliases the answer buffer, which is wiped separately")
		}
	})
}
