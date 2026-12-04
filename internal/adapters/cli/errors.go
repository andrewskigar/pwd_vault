package cli

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"nook/internal/app"
	"nook/internal/domain"
)

// usageError marks a problem with how the command was invoked (exit 2).
type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

// runError marks a failure that happened while a command was running (exit 1).
// Anything cobra returns without this mark failed during parsing, which is a
// usage error.
type runError struct{ err error }

func (e runError) Error() string { return e.err.Error() }
func (e runError) Unwrap() error { return e.err }

// action adapts a command body to cobra, marking its errors as run failures
// unless the body already classified them as usage errors. A value the domain
// rejects (domain.ErrInvalid) is a usage error too, even when it was read
// after the unlock, such as an entry password or notes from stdin.
func action(body func(cmd *cobra.Command, args []string) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		err := body(cmd, args)
		if err == nil {
			return nil
		}
		if _, ok := errors.AsType[usageError](err); ok {
			return err
		}
		if errors.Is(err, domain.ErrInvalid) {
			return usageError{err: err}
		}
		return runError{err: err}
	}
}

// parseNameArg is the entry name a command was given; an invalid one is a
// usage error.
func parseNameArg(arg string) (domain.Name, error) {
	name, err := domain.NewName(arg)
	if err != nil {
		return domain.Name{}, usageError{err: err}
	}
	return name, nil
}

func mutuallyExclusive(a, b string) error {
	return fmt.Errorf("--%s and --%s are mutually exclusive", a, b)
}

// vaultFailure turns vault-level use-case errors into the documented user-facing
// messages; other errors pass through unchanged.
func vaultFailure(err error, path string) error {
	switch {
	case errors.Is(err, app.ErrUnlock):
		// Bare sentinel: the message must not reveal which step failed.
		return app.ErrUnlock
	case errors.Is(err, app.ErrKeyFileRequired):
		return app.ErrKeyFileRequired
	case errors.Is(err, app.ErrKeyFileUnused):
		return app.ErrKeyFileUnused
	case errors.Is(err, app.ErrVaultChanged):
		// Bare sentinel: "save vault:" adds nothing the message lacks.
		return app.ErrVaultChanged
	case errors.Is(err, app.ErrVaultNotFound):
		return fmt.Errorf("no vault at %s; run \"nook init\" first", path)
	case errors.Is(err, app.ErrVaultExists):
		return fmt.Errorf("vault already exists at %s", path)
	}
	return err
}

// entryFailure is vaultFailure plus the per-entry errors, named as the user
// typed them.
func entryFailure(err error, path string, name domain.Name) error {
	switch {
	case errors.Is(err, domain.ErrNotFound):
		return fmt.Errorf("entry %q not found", name.String())
	case errors.Is(err, domain.ErrDuplicate):
		return fmt.Errorf("entry %q already exists", name.String())
	}
	return vaultFailure(err, path)
}

// maxSuggestions caps the names a not-found error offers.
const maxSuggestions = 3

// findEntry is sess.Find with the user-facing failure; a missing entry names
// up to maxSuggestions similar ones: entry "githb" not found; did you mean
// "github"?
func findEntry(sess *app.Session, path string, name domain.Name) (domain.Entry, error) {
	e, err := sess.Find(name)
	if err == nil {
		return e, nil
	}
	if errors.Is(err, domain.ErrNotFound) {
		if similar := sess.Similar(name, maxSuggestions); len(similar) > 0 {
			quoted := make([]string, len(similar))
			for i, n := range similar {
				quoted[i] = strconv.Quote(n.String())
			}
			return domain.Entry{}, fmt.Errorf("entry %q not found; did you mean %s?", name.String(), strings.Join(quoted, ", "))
		}
	}
	return domain.Entry{}, entryFailure(err, path, name)
}

// printResult writes a command's result line to w; a failed write fails the
// command.
func printResult(w io.Writer, format string, args ...any) error {
	if _, err := fmt.Fprintf(w, format, args...); err != nil {
		return fmt.Errorf("write result: %w", err)
	}
	return nil
}

// notef and warnf write a "nook: note:" or "nook: warning:" line to stderr.
// A failed write is ignored: it is not worth failing a command that already
// did its work.
func notef(w io.Writer, format string, args ...any) {
	fmt.Fprintf(w, ProgramName+": note: "+format+"\n", args...)
}

func warnf(w io.Writer, format string, args ...any) {
	fmt.Fprintf(w, ProgramName+": warning: "+format+"\n", args...)
}
