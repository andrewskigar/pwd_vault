package terminal

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"nook/internal/adapters/cli"
)

// readSecretLine is the byte loop behind the raw-mode terminal prompt, so it
// is tested directly with fake readers; the TTY wrapper is verified by hand.

func TestReadSecretLineReturnsTheBytesBeforeTheLineEnd(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "carriage return, as raw mode sends Enter", input: "hunter2\rrest", want: "hunter2"},
		{name: "line feed", input: "hunter2\nrest", want: "hunter2"},
		{name: "empty line", input: "\r", want: ""},
		{name: "backspace deletes the previous byte", input: "hunx\x7fter2\r", want: "hunter2"},
		{name: "ctrl+h deletes the previous byte", input: "hunx\bter2\r", want: "hunter2"},
		{name: "backspace on an empty line is a no-op", input: "\x7f\x7fab\r", want: "ab"},
		{name: "arrow keys are ignored", input: "a\x1b[Ab\x1b[D\x1bOBc\r", want: "abc"},
		{name: "CSI with parameters is ignored", input: "a\x1b[1;5Cb\x1b[3~c\r", want: "abc"},
		{name: "other control bytes are ignored", input: "a\x00\x01\tb\x04c\r", want: "abc"},
		{name: "UTF-8 passes through", input: "pässwörd\r", want: "pässwörd"},
		{name: "EOF after data ends the line", input: "abc", want: "abc"},
		{name: "longer than the buffer", input: strings.Repeat("x", 100) + "\r", want: strings.Repeat("x", 100)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readSecretLine(iotest.OneByteReader(strings.NewReader(tt.input)), make([]byte, 0, 8))

			if err != nil {
				t.Fatalf("readSecretLine error = %v", err)
			}
			if string(got) != tt.want {
				t.Fatalf("readSecretLine = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestReadSecretLineStopsAtTheLineEnd(t *testing.T) {
	t.Parallel()

	r := strings.NewReader("first\rsecond\r")

	if _, err := readSecretLine(r, nil); err != nil {
		t.Fatalf("readSecretLine: %v", err)
	}
	got, err := readSecretLine(r, nil)

	if err != nil || string(got) != "second" {
		t.Fatalf("second readSecretLine = %q, %v, want %q", got, err, "second")
	}
}

func TestReadSecretLineInterruptWipesTheBuffer(t *testing.T) {
	t.Parallel()

	buf := make([]byte, 0, 16)

	got, err := readSecretLine(strings.NewReader("ab\x03cd\r"), buf)

	if !errors.Is(err, cli.ErrInterrupted) {
		t.Fatalf("readSecretLine error = %v, want cli.ErrInterrupted", err)
	}
	if got != nil {
		t.Fatalf("readSecretLine returned %q with the interrupt, want nil", got)
	}
	if all := buf[:cap(buf)]; !bytes.Equal(all, make([]byte, len(all))) {
		t.Fatalf("buffer after interrupt = %q, want it wiped", all)
	}
}

func TestReadSecretLineWipesOutgrownAndDeletedBytes(t *testing.T) {
	t.Parallel()

	buf := make([]byte, 0, 4)

	got, err := readSecretLine(strings.NewReader("abcdx\x7fefgh\r"), buf)

	if err != nil || string(got) != "abcdefgh" {
		t.Fatalf("readSecretLine = %q, %v, want %q", got, err, "abcdefgh")
	}
	if all := buf[:cap(buf)]; !bytes.Equal(all, make([]byte, len(all))) {
		t.Fatalf("outgrown buffer = %q, want it wiped", all)
	}
	if spare := got[len(got):cap(got)]; !bytes.Equal(spare, make([]byte, len(spare))) {
		t.Fatalf("spare capacity of the result = %q, want the deleted byte wiped", spare)
	}
}

func TestReadSecretLineEndOfInputIsEOF(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
	}{
		{name: "EOF with nothing read", input: ""},
		{name: "ctrl+d on an empty line", input: "\x04rest\r"},
		{name: "ctrl+d after the line was erased", input: "a\x7f\x04"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := make([]byte, 0, 8)

			got, err := readSecretLine(strings.NewReader(tt.input), buf)

			if !errors.Is(err, io.EOF) {
				t.Fatalf("readSecretLine error = %v, want one wrapping io.EOF", err)
			}
			if got != nil {
				t.Fatalf("readSecretLine returned %q with EOF, want nil", got)
			}
			if all := buf[:cap(buf)]; !bytes.Equal(all, make([]byte, len(all))) {
				t.Fatalf("buffer after EOF = %q, want it wiped", all)
			}
		})
	}
}

func TestReadSecretLineReadErrorWipesTheBuffer(t *testing.T) {
	t.Parallel()

	injected := errors.New("injected read failure")
	buf := make([]byte, 0, 16)
	r := io.MultiReader(strings.NewReader("secret"), iotest.ErrReader(injected))

	got, err := readSecretLine(r, buf)

	if !errors.Is(err, injected) || got != nil {
		t.Fatalf("readSecretLine = %q, %v, want nil and the read error", got, err)
	}
	if all := buf[:cap(buf)]; !bytes.Equal(all, make([]byte, len(all))) {
		t.Fatalf("buffer after a read error = %q, want it wiped", all)
	}
}
