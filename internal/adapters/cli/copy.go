package cli

import (
	"cmp"
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"save_pwd/internal/domain"
)

const (
	defaultClearAfter = 30 * time.Second
	maxClearAfter     = 10 * time.Minute
	// clearTimeout bounds the read-back and the clear. They run on a context
	// a signal cannot cancel, so a stuck clipboard must not hang the exit.
	clearTimeout = 5 * time.Second
)

// uncopyable is the error for a value the clipboard would not hold byte for
// byte. A mangled copy would read back as "changed" and so never be cleared.
func uncopyable(what entryField) error {
	return fmt.Errorf("this %s cannot be copied safely (it contains a NUL byte or invalid UTF-8); use --field %s without --copy", what, what)
}

// clipboardCopy is get --copy: it puts an entry's password, or with --field
// another field, on the clipboard, waits, and clears the clipboard again if
// it still holds that value.
//
// Invariants: once Set may have put the value on the clipboard, every return
// goes through clearIfOurs (only a second signal, which kills the process,
// skips it); and the value reaches only Set and the compare, never a stream
// or an error.
type clipboardCopy struct {
	clipboard Clipboard
	// show writes the masked block: entryWriter.
	show   func(io.Writer, domain.Entry, revealed, bool) error
	after  func(d time.Duration) <-chan time.Time
	out    io.Writer
	errOut io.Writer
}

func newClipboardCopy(d Deps) clipboardCopy {
	return clipboardCopy{show: entryWriter(d), clipboard: d.Clipboard, after: d.After, out: d.Streams.Out, errOut: d.Streams.Err}
}

// run copies e's password, or field when it is set, and blocks for
// clearAfter or until ctx is cancelled. It returns nil after the countdown
// and ctx.Err() after a cancellation, so Execute reports the signal's exit
// code; a clear failure wins over both, because the value is still on the
// clipboard. An empty field is refused: copying "" would only clear the
// clipboard.
func (c clipboardCopy) run(ctx context.Context, e domain.Entry, r revealed, field entryField, clearAfter time.Duration) error {
	what := cmp.Or(field, fieldPassword)
	// The clipboard takes text: this string, which cannot be wiped, is the one
	// copy of the value made for it (a residual SECURITY.md lists).
	pw := string(what.bytes(e, r))
	if pw == "" {
		return fmt.Errorf("entry %q has no %s to copy", e.Name().String(), what)
	}
	if !copyable(pw) {
		return uncopyable(what)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.clipboard.Set(ctx, pw); err != nil && ctx.Err() == nil {
		return fmt.Errorf("copy to clipboard: %w", err)
	}
	waitErr := c.showAndWait(ctx, e, r, field, clearAfter)
	if err := c.clearIfOurs(ctx, pw); err != nil {
		return err
	}
	return waitErr
}

// showAndWait prints the masked block (for a password copy without --field;
// a --field copy prints nothing on stdout, so copied notes never reach the
// screen) and the notice, then blocks until clearAfter passes or ctx is done.
// A cancellation that came during Set, or a failed stdout write, returns at
// once so the clipboard is cleared now.
func (c clipboardCopy) showAndWait(ctx context.Context, e domain.Entry, r revealed, field entryField, clearAfter time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if field == "" {
		if err := c.show(c.out, e, r, false); err != nil {
			return fmt.Errorf("write entry: %w", err)
		}
	}
	fmt.Fprintf(c.errOut, "%s copied to the clipboard; it will be cleared in %s (Ctrl+C clears it now)\n", cmp.Or(field, fieldPassword).label(), clearAfter)
	select {
	case <-c.after(clearAfter):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// clearIfOurs empties the clipboard unless the user has copied something
// else since. An unreadable clipboard is cleared anyway: leaving the password
// exposed is worse than losing what the user may have copied. It runs on a
// context detached from ctx's cancellation, because a signal is exactly when
// the clear must still happen.
func (c clipboardCopy) clearIfOurs(ctx context.Context, pw string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), clearTimeout)
	defer cancel()
	got, err := c.clipboard.Get(ctx)
	switch {
	case err != nil:
		fmt.Fprintf(c.errOut, "%s: warning: could not read the clipboard back (%v); clearing it anyway\n", programName, err)
	case !sameText(got, pw):
		fmt.Fprintln(c.errOut, "The clipboard changed since the copy, so it was not cleared.")
		return nil
	}
	if err := c.clipboard.Set(ctx, ""); err != nil {
		return fmt.Errorf("could not clear clipboard: %w", err)
	}
	fmt.Fprintln(c.errOut, "Clipboard cleared.")
	return nil
}

// copyable reports whether every platform clipboard keeps text unchanged:
// CF_UNICODETEXT ends at a NUL, and UTF-16 or a paste tool would replace
// invalid UTF-8. domain.Password already rejects invalid UTF-8, so only NUL
// reaches the refusal; the UTF-8 check stays as defence in depth.
func copyable(text string) bool {
	return utf8.ValidString(text) && !strings.ContainsRune(text, 0)
}

// sameText compares in constant time, ignoring one trailing newline on each
// side, which pbpaste and wl-paste may add or drop. The byte copies of the
// secrets are wiped afterwards.
func sameText(got, want string) bool {
	g := []byte(strings.TrimSuffix(got, "\n"))
	w := []byte(strings.TrimSuffix(want, "\n"))
	defer clear(g)
	defer clear(w)
	return subtle.ConstantTimeCompare(g, w) == 1
}

// label is f as the start of a sentence: Password, Username, URL, Notes.
func (f entryField) label() string {
	switch f {
	case fieldURL:
		return "URL"
	case fieldTOTP:
		return "TOTP code"
	}
	return strings.ToUpper(string(f[:1])) + string(f[1:])
}
