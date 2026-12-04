package terminal

import (
	"errors"
	"io"

	"nook/internal/adapters/cli"
)

// Bytes a raw-mode terminal sends for keys the secret reader acts on.
const (
	keyInterrupt = 0x03 // Ctrl+C
	keyEndOfFile = 0x04 // Ctrl+D
	keyCtrlH     = 0x08
	keyEscape    = 0x1b
	keyDelete    = 0x7f // Backspace on most terminals
)

// escapeState tracks an ANSI escape sequence being skipped, so keys such as
// the arrows never end up in a secret.
type escapeState int

const (
	escapeNone  escapeState = iota
	escapeStart             // after ESC
	escapeCSI               // after ESC [, until a final byte
	escapeSS3               // after ESC O, for exactly one more byte
)

// secretLine accumulates one secret, keeping every byte it ever held inside a
// buffer it wipes.
type secretLine struct {
	buf    []byte
	escape escapeState
}

// readSecretLine reads one secret line from a raw-mode terminal, byte by byte
// so nothing after the line end is consumed. It appends to buf[:0], and the
// result may share buf's backing array. Enter (\r or \n) ends the line,
// Ctrl+C returns cli.ErrInterrupted, and Ctrl+D on an empty line or EOF with
// nothing read returns io.EOF. On every error buf and any outgrown copy are
// wiped.
func readSecretLine(r io.Reader, buf []byte) ([]byte, error) {
	l := secretLine{buf: buf[:0]}
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		if n == 1 {
			done, ferr := l.feed(b[0])
			if ferr != nil {
				l.wipe()
				return nil, ferr
			}
			if done {
				return l.buf, nil
			}
			continue
		}
		if err == nil {
			continue
		}
		if errors.Is(err, io.EOF) && len(l.buf) > 0 {
			return l.buf, nil
		}
		l.wipe()
		return nil, err
	}
}

// feed handles one input byte and reports whether the line is complete.
// Interrupt and Enter win over a half-read escape sequence.
func (l *secretLine) feed(c byte) (bool, error) {
	switch c {
	case keyInterrupt:
		return false, cli.ErrInterrupted
	case '\r', '\n':
		return true, nil
	}
	if l.skipEscape(c) {
		return false, nil
	}
	switch {
	case c == keyEndOfFile && len(l.buf) == 0:
		return false, io.EOF
	case c == keyDelete || c == keyCtrlH:
		l.deleteLast()
	case c == keyEscape:
		l.escape = escapeStart
	case c < 0x20:
		// Other control bytes (Tab, Ctrl+D mid-line, ...) are never secret text.
	default:
		l.append(c)
	}
	return false, nil
}

// skipEscape consumes c when it belongs to an escape sequence in progress.
func (l *secretLine) skipEscape(c byte) bool {
	switch l.escape {
	case escapeNone:
		return false
	case escapeStart:
		switch c {
		case '[':
			l.escape = escapeCSI
		case 'O':
			l.escape = escapeSS3
		default:
			// ESC plus one key is how terminals send Alt+key.
			l.escape = escapeNone
		}
	case escapeCSI:
		// Parameter and intermediate bytes stay below 0x40; 0x40-0x7e ends it.
		if c >= 0x40 && c <= 0x7e {
			l.escape = escapeNone
		}
	case escapeSS3:
		l.escape = escapeNone
	}
	return true
}

// deleteLast removes the previous byte (not rune, matching the old
// term.ReadPassword) and zeroes it at once.
func (l *secretLine) deleteLast() {
	if len(l.buf) == 0 {
		return
	}
	l.buf[len(l.buf)-1] = 0
	l.buf = l.buf[:len(l.buf)-1]
}

// append adds c, growing by hand so the outgrown array is wiped rather than
// left to the garbage collector the way the built-in append would.
func (l *secretLine) append(c byte) {
	if len(l.buf) < cap(l.buf) {
		l.buf = append(l.buf, c)
		return
	}
	grown := make([]byte, len(l.buf), 2*cap(l.buf)+16)
	copy(grown, l.buf)
	clear(l.buf[:cap(l.buf)])
	l.buf = append(grown, c)
}

func (l *secretLine) wipe() {
	clear(l.buf[:cap(l.buf)])
	l.buf = nil
}
