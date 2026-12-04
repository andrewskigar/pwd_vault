package terminal

import (
	"fmt"
	"io"
	"os"
	"os/signal"

	"golang.org/x/term"

	"nook/internal/adapters/cli"
	"nook/internal/adapters/cli/signals"
)

// secretBufferSize is the initial capacity of a prompted secret's buffer;
// longer secrets grow it, wiping each outgrown copy.
const secretBufferSize = 64

// prompter reads secrets from a TTY with echo off. It is a thin
// wrapper over x/term, readSecretLine and signals.Watch, verified by hand
// rather than by automated tests.
type prompter struct {
	in      *os.File
	prompts io.Writer
	exit    func(code int)
}

// NewPrompter reads secrets from in and writes prompts to prompts.
// ReadSecret returns cli.ErrNoTerminal when in is not a terminal, and
// cli.ErrInterrupted when the user presses Ctrl+C. A termination signal during
// the read restores the terminal, wipes the partial secret and ends the
// process through exit.
func NewPrompter(in *os.File, prompts io.Writer, exit func(code int)) cli.Prompter {
	return prompter{in: in, prompts: prompts, exit: exit}
}

func (p prompter) ReadSecret(prompt string) ([]byte, error) {
	fd := int(p.in.Fd())
	if !term.IsTerminal(fd) {
		return nil, cli.ErrNoTerminal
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
// as a byte instead, and readSecretLine returns cli.ErrInterrupted for it. The
// deferred restore runs on every return path, so the shell never keeps echo
// off.
//
// SIGTERM and SIGHUP still arrive while the terminal is raw, and the blocked
// Read cannot be cancelled, so they are handled here: the watcher restores the
// terminal, wipes the buffer and ends the process itself. A grown copy inside
// readSecretLine is out of reach, which is acceptable as the process exits
// next.
func (p prompter) readRaw(fd int) ([]byte, error) {
	old, err := term.MakeRaw(fd)
	if err != nil {
		return nil, err
	}
	defer func() { _ = term.Restore(fd, old) }()
	buf := make([]byte, 0, secretBufferSize)

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, signals.Termination()...)
	stop := signals.Watch(sigs, func() {
		_ = term.Restore(fd, old)
		clear(buf[:cap(buf)])
		fmt.Fprintf(p.prompts, "\n%s: %v\n", cli.ProgramName, cli.ErrInterrupted)
	}, p.exit)
	// Deferred calls run last-in first-out: unsubscribe, then stop the
	// watcher, then restore the terminal.
	defer stop()
	defer signal.Stop(sigs)
	return readSecretLine(p.in, buf)
}
