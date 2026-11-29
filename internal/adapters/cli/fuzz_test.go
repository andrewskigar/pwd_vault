package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"save_pwd/internal/domain"
)

// FuzzReadSecretLine drives the raw-mode secret reader with arbitrary
// keystrokes. Whatever arrives, it must never panic, never keep a control
// byte, never read past the line end, keep plain typing exactly, and leave
// the caller's buffer zeroed whenever it is no longer the result.
func FuzzReadSecretLine(f *testing.F) {
	f.Add([]byte("hunter2\r"), uint8(4))
	f.Add([]byte("ab\x7fc\n"), uint8(0))
	f.Add([]byte("a\x1b[1;5Cb\r"), uint8(1))
	f.Add([]byte("x\x1bOAy\n"), uint8(2))
	f.Add([]byte("secret\x03"), uint8(8))
	f.Add([]byte("\x04"), uint8(0))
	f.Add([]byte("p\xc3\xa4ss"), uint8(3))
	f.Add([]byte("\x1b[\r rest"), uint8(16))

	f.Fuzz(func(t *testing.T, input []byte, capacity uint8) {
		buf := bytes.Repeat([]byte{0xaa}, int(capacity))
		r := bytes.NewReader(input)
		got, err := readSecretLine(r, buf)

		lineEnd := bytes.IndexAny(input, "\r\n")
		interrupt := bytes.IndexByte(input, keyInterrupt)
		stop := len(input)
		if lineEnd >= 0 {
			stop = lineEnd + 1
		}
		if interrupt >= 0 && interrupt < stop {
			stop = interrupt + 1
		}
		if consumed := len(input) - r.Len(); consumed > stop {
			t.Fatalf("read %d bytes, past the line end at %d", consumed, stop)
		}

		if err != nil {
			if got != nil {
				t.Fatalf("error %v came with a result", err)
			}
			consumed := input[:len(input)-r.Len()]
			if errors.Is(err, ErrInterrupted) != (bytes.IndexByte(consumed, keyInterrupt) == len(consumed)-1 && len(consumed) > 0) {
				t.Fatalf("got %v after reading %q; ErrInterrupted must mean the last byte read was Ctrl+C", err, consumed)
			}
			if !allZero(buf) {
				t.Fatalf("buffer not wiped after %v", err)
			}
			return
		}
		for _, c := range got {
			if c < 0x20 || c == keyDelete {
				t.Fatalf("result kept control byte %#x", c)
			}
		}
		if cap(got) > 0 && cap(buf) > 0 && &got[:cap(got)][0] != &buf[:cap(buf)][0] && !allZero(buf) {
			t.Fatalf("outgrown buffer not wiped")
		}
		// Typing with no control bytes or escapes must come back unchanged.
		end := len(input)
		if lineEnd >= 0 {
			end = lineEnd
		}
		if plain(input[:end]) && !bytes.Equal(got, input[:end]) {
			t.Fatalf("plain typing %q came back as %q", input[:end], got)
		}
	})
}

func plain(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c == keyDelete {
			return false
		}
	}
	return true
}

func allZero(b []byte) bool {
	for _, c := range b[:cap(b)] {
		if c != 0 {
			return false
		}
	}
	return true
}

// FuzzShellQuote checks the hint add --generate prints: for every valid
// entry name, sh must read the quoted form back as exactly that name, in one
// word, with nothing expanded; and the forms PowerShell supports must hold
// nothing it would expand or end the string at.
func FuzzShellQuote(f *testing.F) {
	for _, s := range []string{
		"mail", "-dash", "two words", "it's", "$HOME", "a`b", `back\slash`, "bang!",
		"100%", "caret^", "‘curly’", "“dq”", "café", "a\"b", "x'y$z",
	} {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, s string) {
		n, err := domain.NewName(s)
		if err != nil {
			return
		}
		name := n.String()
		quoted := shellQuote(name)

		word, ok := posixWord(quoted)
		if !ok {
			t.Fatalf("sh would expand, split or misparse %q (for %q)", quoted, name)
		}
		if word != name {
			t.Fatalf("sh reads %q as %q, want %q", quoted, word, name)
		}

		switch {
		case strings.HasPrefix(quoted, `"`):
			if inner := quoted[1 : len(quoted)-1]; strings.ContainsAny(inner, "$`\"“”„") {
				t.Fatalf("PowerShell would expand or end %q", quoted)
			}
		case strings.HasPrefix(quoted, "'") && !strings.ContainsAny(name, "'‘’‚‛"):
			if strings.ContainsAny(quoted[1:len(quoted)-1], "'‘’‚‛") {
				t.Fatalf("PowerShell would end %q early", quoted)
			}
		}
	})
}

// posixWord parses s as a single POSIX shell word and reports false if sh
// (or interactive bash) would split it, expand anything in it or reject it.
// Outside quotes it accepts only bytes that are never special.
func posixWord(s string) (string, bool) {
	var out strings.Builder
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c == '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return "", false
			}
			out.WriteString(s[i+1 : i+1+j])
			i += j + 2
		case c == '"':
			j := strings.IndexByte(s[i+1:], '"')
			if j < 0 {
				return "", false
			}
			inner := s[i+1 : i+1+j]
			// $ and ` expand, \ escapes, ! is history expansion in bash.
			if strings.ContainsAny(inner, "$`\\!") {
				return "", false
			}
			out.WriteString(inner)
			i += j + 2
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9',
			strings.IndexByte("._@+=,:/-", c) >= 0:
			out.WriteByte(c)
			i++
		default:
			return "", false
		}
	}
	return out.String(), true
}
