package cli

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

// secretBufferSize is the initial capacity of a prompted secret's buffer;
// longer secrets grow it, wiping each outgrown copy.
const secretBufferSize = 64

// terminalPrompter reads secrets from a TTY with echo off. It is a thin
// wrapper over x/term and readSecretLine, verified by hand rather than by
// automated tests.
type terminalPrompter struct {
	in      *os.File
	prompts io.Writer
}

// NewTerminalPrompter reads secrets from in and writes prompts to prompts.
// ReadSecret returns ErrNoTerminal when in is not a terminal, and
// ErrInterrupted when the user presses Ctrl+C.
func NewTerminalPrompter(in *os.File, prompts io.Writer) Prompter {
	return terminalPrompter{in: in, prompts: prompts}
}

func (p terminalPrompter) ReadSecret(prompt string) ([]byte, error) {
	fd := int(p.in.Fd())
	if !term.IsTerminal(fd) {
		return nil, ErrNoTerminal
	}
	fmt.Fprint(p.prompts, prompt)
	secret, err := p.readRaw(fd)
	// The user's Enter is not echoed, so end the prompt line ourselves. This
	// runs after readRaw restored the terminal, so "\n" also returns the
	// cursor to the start of the line.
	fmt.Fprintln(p.prompts)
	if err != nil {
		return nil, fmt.Errorf("read secret: %w", err)
	}
	return secret, nil
}

// readRaw reads one secret line with the terminal in raw mode. Raw mode turns
// echo off and also stops the terminal from turning Ctrl+C into SIGINT (Unix
// ISIG) or CTRL_C_EVENT (Windows processed input), which the process-wide
// signal handler would swallow while the read waits for Enter; Ctrl+C arrives
// as a byte instead, and readSecretLine returns ErrInterrupted for it. The
// deferred restore runs on every return path, so the shell never keeps echo
// off.
func (p terminalPrompter) readRaw(fd int) ([]byte, error) {
	old, err := term.MakeRaw(fd)
	if err != nil {
		return nil, err
	}
	defer func() { _ = term.Restore(fd, old) }()
	return readSecretLine(p.in, make([]byte, 0, secretBufferSize))
}
