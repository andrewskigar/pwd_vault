package cli

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// Prompter reads a secret without echo; the prompt goes to stderr. Ctrl+C at
// the prompt is ErrInterrupted.
type Prompter interface {
	ReadSecret(prompt string) ([]byte, error)
}

// ErrNoTerminal means a secret was needed but stdin is not a terminal.
var ErrNoTerminal = errors.New("no terminal available; use --password-stdin")

// ErrInterrupted means the user pressed Ctrl+C at a prompt. Execute maps it,
// like a cancelled context, to exit code 130.
var ErrInterrupted = errors.New("interrupted")

var (
	errNoStdinPassword = errors.New("no password provided on stdin")
	errMasterMismatch  = errors.New("master passwords do not match")
	errEntryMismatch   = errors.New("entry passwords do not match")
)

const (
	promptMaster          = "Master password: "
	promptRepeatMaster    = "Repeat master password: "
	promptNewMaster       = "New master password: "
	promptRepeatNewMaster = "Repeat new master password: "
	promptEntry           = "Entry password: "
	promptRepeatEntry     = "Repeat entry password: "
	promptNotes           = "Notes: "
)

// rootOptions are the persistent flags shared by every vault command.
type rootOptions struct {
	vaultPath     string
	passwordStdin bool
	noAgent       bool
	keyFile       string
}

// lineReader hands out stdin lines in order. One instance is shared by a whole
// invocation, so later secrets read the lines after the master password.
type lineReader struct {
	r *bufio.Reader
}

func newLineReader(in io.Reader) *lineReader {
	return &lineReader{r: bufio.NewReader(in)}
}

// next returns the next line without its line ending; an empty or missing
// line is an error because it can never be a valid secret.
func (l *lineReader) next() ([]byte, error) {
	line, err := l.line()
	if err != nil {
		return nil, err
	}
	if len(line) == 0 {
		return nil, errNoStdinPassword
	}
	return line, nil
}

// line returns the next line without its line ending; a missing line at EOF
// is empty, not an error.
func (l *lineReader) line() ([]byte, error) {
	line, err := l.r.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		clear(line)
		return nil, fmt.Errorf("read stdin: %w", err)
	}
	return bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r")), nil
}

// secretSource reads secrets from stdin lines or the prompter, as chosen by
// --password-stdin.
type secretSource struct {
	opts     *rootOptions
	prompter Prompter
	lines    *lineReader
	// For the key file (keyfile.go): where to look it up, how to read it,
	// and how to create one.
	lookupEnv    func(string) (string, bool)
	readFile     func(path string) ([]byte, error)
	writePrivate func(path string, data []byte) error
	random       io.Reader
}

// agentAllowed reports whether a command may talk to the unlock agent:
// never with --no-agent, and never with --password-stdin, so scripts behave
// exactly as they did before the agent existed. unlock is the one exception
// and does not ask.
func (s *secretSource) agentAllowed() bool {
	return !s.opts.passwordStdin && !s.opts.noAgent
}

// newMaster reads a master password for a new vault. Prompted passwords are
// confirmed; a stdin password is not, since scripts cannot mistype.
func (s *secretSource) newMaster() (app.MasterPassword, error) {
	return s.confirmedMaster(promptMaster, promptRepeatMaster)
}

// replacementMaster reads the master password that replaces the current one:
// two matching prompts, or the next stdin line (the one after the current
// master password) without confirmation, like newMaster.
func (s *secretSource) replacementMaster() (app.MasterPassword, error) {
	return s.confirmedMaster(promptNewMaster, promptRepeatNewMaster)
}

// confirmedMaster reads a master password a vault is about to be written
// with: the next stdin line, or the prompt and repeat prompt given, matching.
func (s *secretSource) confirmedMaster(prompt, repeat string) (app.MasterPassword, error) {
	if s.opts.passwordStdin {
		line, err := s.lines.next()
		if err != nil {
			return app.MasterPassword{}, err
		}
		return app.NewMasterPassword(line), nil
	}
	first, err := s.promptConfirmed(prompt, repeat, errMasterMismatch)
	if err != nil {
		return app.MasterPassword{}, err
	}
	return app.NewMasterPassword(first), nil
}

// master reads the master password of an existing vault: one prompt or the
// first stdin line. A typo surfaces as the unlock error, so no confirmation.
// With a key file (--key-file or SAVE_PWD_KEY_FILE), its digest comes along.
func (s *secretSource) master() (app.MasterPassword, error) {
	b, err := s.read(promptMaster)
	if err != nil {
		return app.MasterPassword{}, err
	}
	mp := app.NewMasterPassword(b)
	path, ok := s.keyFilePath()
	if !ok {
		return mp, nil
	}
	digest, err := s.keyFileDigest(path)
	if err != nil {
		mp.Wipe()
		return app.MasterPassword{}, err
	}
	return mp.WithKeyFile(digest), nil
}

// newEntryPassword reads an entry password: two matching prompts, or the next
// stdin line. The returned Secret owns the bytes read, never a string copy;
// the caller wipes it. A rejected value is wiped by domain.NewPassword.
func (s *secretSource) newEntryPassword() (domain.Secret, error) {
	var (
		b   []byte
		err error
	)
	if s.opts.passwordStdin {
		b, err = s.lines.next()
	} else {
		b, err = s.promptConfirmed(promptEntry, promptRepeatEntry, errEntryMismatch)
	}
	if err != nil {
		return domain.Secret{}, err
	}
	return domain.NewPassword(b)
}

// notes reads an entry's notes: one hidden prompt with no confirmation, or the
// next stdin line, where an empty or missing line is empty notes. The
// returned Secret owns the bytes read; the caller wipes it.
func (s *secretSource) notes() (domain.Secret, error) {
	var (
		b   []byte
		err error
	)
	if s.opts.passwordStdin {
		b, err = s.lines.line()
	} else {
		b, err = s.prompter.ReadSecret(promptNotes)
	}
	if err != nil {
		return domain.Secret{}, err
	}
	return domain.NewNotes(b)
}

// answer reads a plain, non-secret reply from the next stdin line. Without
// --password-stdin the master password came from the prompter, so this is the
// first line of stdin; with it, the line after the master password. A missing
// line (EOF) is an empty answer.
func (s *secretSource) answer() (string, error) {
	line, err := s.lines.line()
	if err != nil {
		return "", err
	}
	return string(line), nil
}

// read returns one secret from the next stdin line or a single prompt.
func (s *secretSource) read(prompt string) ([]byte, error) {
	if s.opts.passwordStdin {
		return s.lines.next()
	}
	return s.prompter.ReadSecret(prompt)
}

// promptConfirmed prompts twice and returns the first secret when both match;
// otherwise it wipes both and returns mismatch.
func (s *secretSource) promptConfirmed(prompt, repeat string, mismatch error) ([]byte, error) {
	first, err := s.prompter.ReadSecret(prompt)
	if err != nil {
		return nil, err
	}
	second, err := s.prompter.ReadSecret(repeat)
	defer clear(second)
	if err != nil {
		clear(first)
		return nil, err
	}
	if subtle.ConstantTimeCompare(first, second) != 1 {
		clear(first)
		return nil, mismatch
	}
	return first, nil
}
