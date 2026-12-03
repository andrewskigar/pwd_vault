package cli

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// vaultFailure turns vault-level use-case errors into the spec's user-facing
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
		return fmt.Errorf("no vault at %s; run \"save_pwd init\" first", path)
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

// printResult writes a command's result line to w; a failed write fails the
// command.
func printResult(w io.Writer, format string, args ...any) error {
	if _, err := fmt.Fprintf(w, format, args...); err != nil {
		return fmt.Errorf("write result: %w", err)
	}
	return nil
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
