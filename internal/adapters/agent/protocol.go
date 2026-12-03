package agent

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
	"unicode/utf8"

	"save_pwd/internal/app"
)

// The wire protocol: one request and one response per connection, each a
// frame of a 4-byte big-endian length n (1 <= n <= maxFrame) and n bytes.
const (
	frameHeaderSize = 4
	maxFrame        = 4096
	pathLenSize     = 2
	durationSize    = 8
)

// op is the first byte of a request body.
type op byte

const (
	opPut    op = 1
	opGet    op = 2
	opForget op = 3
	opLock   op = 4
	// opStatus asks how long a vault stays unlocked, without restarting its
	// idle timer and without the key.
	opStatus op = 5
)

// status is the first byte of a response body.
type status byte

const (
	statusOK    status = 0
	statusNoKey status = 1
)

var (
	errFrameSize   = errors.New("frame length out of range")
	errUnknownOp   = errors.New("unknown request op")
	errBadLength   = errors.New("message has missing or trailing bytes")
	errEmptyPath   = errors.New("vault path is empty")
	errPathUTF8    = errors.New("vault path is not valid UTF-8")
	errPathTooLong = errors.New("vault path is too long for the agent protocol")
	errDurations   = errors.New("idle must be in (0, 8h], max in (0, 24h], and idle not above max")
	errBadResponse = errors.New("the unlock agent sent a malformed answer")
)

// request is a decoded request. key is a buffer of its own, which the
// receiver owns and wipes.
type request struct {
	op        op
	path      string
	key       []byte
	idle, max time.Duration
}

// readFrame reads one frame and returns its body. A frame that is empty,
// oversize or cut short is an error.
func readFrame(r io.Reader) ([]byte, error) {
	var header [frameHeaderSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > maxFrame {
		return nil, errFrameSize
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		clear(body)
		// io.EOF is kept for a peer that closed before sending any byte.
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return body, nil
}

// writeFrame writes body as one frame in a single Write.
func writeFrame(w io.Writer, body []byte) error {
	if len(body) == 0 || len(body) > maxFrame {
		return errFrameSize
	}
	buf := binary.BigEndian.AppendUint32(make([]byte, 0, frameHeaderSize+len(body)), uint32(len(body)))
	buf = append(buf, body...)
	defer clear(buf)
	_, err := w.Write(buf)
	return err
}

func encodePut(path string, key []byte, idle, max time.Duration) ([]byte, error) {
	b, err := appendPath([]byte{byte(opPut)}, path, app.VaultKeySize+2*durationSize)
	if err != nil {
		return nil, err
	}
	b = append(b, key...)
	b = binary.BigEndian.AppendUint64(b, uint64(idle))
	return binary.BigEndian.AppendUint64(b, uint64(max)), nil
}

func encodePathRequest(o op, path string) ([]byte, error) {
	return appendPath([]byte{byte(o)}, path, 0)
}

func encodeLock() []byte { return []byte{byte(opLock)} }

// appendPath appends path with its length, checking that it and the after
// bytes that follow it still fit in a frame.
func appendPath(b []byte, path string, after int) ([]byte, error) {
	if path == "" {
		return nil, errEmptyPath
	}
	if len(b)+pathLenSize+len(path)+after > maxFrame {
		return nil, errPathTooLong
	}
	b = binary.BigEndian.AppendUint16(b, uint16(len(path)))
	return append(b, path...), nil
}

// decodeRequest parses a request body. Anything but an exact, valid request
// is an error, and the server then closes the connection unanswered.
func decodeRequest(body []byte) (request, error) {
	if len(body) == 0 {
		return request{}, errBadLength
	}
	o, rest := op(body[0]), body[1:]
	switch o {
	case opLock:
		if len(rest) != 0 {
			return request{}, errBadLength
		}
		return request{op: o}, nil
	case opGet, opForget, opStatus:
		path, rest, err := decodePath(rest)
		if err != nil {
			return request{}, err
		}
		if len(rest) != 0 {
			return request{}, errBadLength
		}
		return request{op: o, path: path}, nil
	case opPut:
		return decodePut(rest)
	}
	return request{}, fmt.Errorf("%w %d", errUnknownOp, o)
}

func decodePut(b []byte) (request, error) {
	path, rest, err := decodePath(b)
	if err != nil {
		return request{}, err
	}
	if len(rest) != app.VaultKeySize+2*durationSize {
		return request{}, errBadLength
	}
	idle := time.Duration(binary.BigEndian.Uint64(rest[app.VaultKeySize:]))
	max := time.Duration(binary.BigEndian.Uint64(rest[app.VaultKeySize+durationSize:]))
	if !validDurations(idle, max) {
		return request{}, errDurations
	}
	key := make([]byte, app.VaultKeySize)
	copy(key, rest[:app.VaultKeySize])
	return request{op: opPut, path: path, key: key, idle: idle, max: max}, nil
}

func validDurations(idle, max time.Duration) bool {
	return idle > 0 && idle <= app.MaxUnlockIdle && max > 0 && max <= app.MaxUnlockLifetime && idle <= max
}

func decodePath(b []byte) (path string, rest []byte, err error) {
	if len(b) < pathLenSize {
		return "", nil, errBadLength
	}
	n := int(binary.BigEndian.Uint16(b))
	b = b[pathLenSize:]
	if n == 0 {
		return "", nil, errEmptyPath
	}
	if len(b) < n {
		return "", nil, errBadLength
	}
	if !utf8.Valid(b[:n]) {
		return "", nil, errPathUTF8
	}
	return string(b[:n]), b[n:], nil
}

// keyResponse is an ok answer carrying a copy of key; the caller wipes it.
func keyResponse(key []byte) []byte {
	return append([]byte{byte(statusOK)}, key...)
}

func statusResponse(s status) []byte { return []byte{byte(s)} }

// decodeOK accepts only a bare ok answer.
func decodeOK(body []byte) error {
	if len(body) != 1 || status(body[0]) != statusOK {
		return errBadResponse
	}
	return nil
}

// decodeKey parses the answer to a get: a new key buffer, ErrNoKey, or
// errBadResponse.
func decodeKey(body []byte) (app.VaultKey, error) {
	if len(body) == 1 && status(body[0]) == statusNoKey {
		return app.VaultKey{}, ErrNoKey
	}
	if len(body) != 1+app.VaultKeySize || status(body[0]) != statusOK {
		return app.VaultKey{}, errBadResponse
	}
	key := make([]byte, app.VaultKeySize)
	copy(key, body[1:])
	return app.NewVaultKey(key)
}

// statusAnswer is an ok answer to a status: how long until the key's idle
// deadline and until its maximum lifetime ends.
func statusAnswer(idleLeft, maxLeft time.Duration) []byte {
	b := binary.BigEndian.AppendUint64([]byte{byte(statusOK)}, uint64(idleLeft))
	return binary.BigEndian.AppendUint64(b, uint64(maxLeft))
}

// decodeStatus parses the answer to a status: the time left until each
// deadline, ErrNoKey, or errBadResponse. Both durations must be positive
// and within the bounds put accepts, the idle one not above the other.
func decodeStatus(body []byte) (idleLeft, maxLeft time.Duration, err error) {
	if len(body) == 1 && status(body[0]) == statusNoKey {
		return 0, 0, ErrNoKey
	}
	if len(body) != 1+2*durationSize || status(body[0]) != statusOK {
		return 0, 0, errBadResponse
	}
	idleLeft = time.Duration(binary.BigEndian.Uint64(body[1:]))
	maxLeft = time.Duration(binary.BigEndian.Uint64(body[1+durationSize:]))
	if !validDurations(idleLeft, maxLeft) {
		return 0, 0, errBadResponse
	}
	return idleLeft, maxLeft, nil
}
