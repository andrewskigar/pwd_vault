package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"save_pwd/internal/domain"
)

const (
	flagShow       = "show"
	flagField      = "field"
	flagJSON       = "json"
	flagCopy       = "copy"
	flagClearAfter = "clear-after"
)

type getOptions struct {
	show       bool
	field      string
	json       bool
	copy       bool
	clearAfter time.Duration
}

// getMode is what get does once the entry is found.
type getMode int

const (
	modeBlock getMode = iota
	modeField
	modeJSON
	modeCopy
)

// entryField is a --field value: one entry attribute printed bare.
type entryField string

const (
	fieldPassword entryField = "password"
	fieldUsername entryField = "username"
	fieldURL      entryField = "url"
	fieldNotes    entryField = "notes"
	fieldKind     entryField = "kind"
	fieldName     entryField = "name"
	fieldCreated  entryField = "created"
	fieldUpdated  entryField = "updated"
	fieldExpires  entryField = "expires"
	// fieldTOTP is not stored: it is the current one-time code computed from
	// the TOTP secret in the notes (findTOTP).
	fieldTOTP entryField = "totp"
)

// entryFields is the --field vocabulary in the order help and errors list it.
func entryFields() []entryField {
	return []entryField{
		fieldPassword, fieldUsername, fieldURL, fieldNotes, fieldKind,
		fieldName, fieldCreated, fieldUpdated, fieldExpires, fieldTOTP,
	}
}

func newGetCommand(d Deps, locator vaultLocator, secrets *secretSource) *cobra.Command {
	var opts getOptions
	cmd := &cobra.Command{
		Use:   "get <name>",
		Short: "Print an entry, with the password masked unless --show",
		Args:  cobra.ExactArgs(1),
		RunE: action(func(cmd *cobra.Command, args []string) error {
			name, err := domain.NewName(args[0])
			if err != nil {
				return usageError{err: err}
			}
			mode, err := opts.mode(cmd.Flags())
			if err != nil {
				return usageError{err: err}
			}
			// --field names what to print, or with --copy what to copy.
			var field entryField
			if cmd.Flags().Changed(flagField) {
				if field, err = parseEntryField(opts.field); err != nil {
					return usageError{err: err}
				}
			}
			path, err := locator.resolve()
			if err != nil {
				return err
			}
			wantPassword, wantNotes := opts.needs(mode, field)
			e, r, err := fetchEntry(cmd, d, path, secrets, name, wantPassword, wantNotes)
			if err != nil {
				return err
			}
			defer r.Wipe()
			noteIfExpired(d, e)
			if field == fieldTOTP {
				if r.totp, err = currentTOTP(d, e, r); err != nil {
					return err
				}
			}
			switch mode {
			case modeBlock:
				if err := entryWriter(d)(d.Streams.Out, e, r, opts.show); err != nil {
					return fmt.Errorf("write entry: %w", err)
				}
			case modeField:
				return writeField(d.Streams.Out, e, r, field)
			case modeJSON:
				return writeEntryJSON(d.Streams.Out, e, r, opts.show)
			case modeCopy:
				return newClipboardCopy(d).run(cmd.Context(), e, r, field, opts.clearAfter)
			}
			return nil
		}),
	}
	cmd.Flags().BoolVar(&opts.show, flagShow, false, "print the password in clear text")
	cmd.Flags().StringVar(&opts.field, flagField, "",
		"print only this field's value, or copy it with --copy: "+fieldNames()+"; password is printed in clear text")
	cmd.Flags().BoolVar(&opts.json, flagJSON, false,
		"print the entry as one JSON object, with the password masked unless --show")
	cmd.Flags().BoolVar(&opts.copy, flagCopy, false,
		"copy the password (or the --field value) to the clipboard and clear it after --clear-after")
	cmd.Flags().DurationVar(&opts.clearAfter, flagClearAfter, defaultClearAfter,
		"how long --copy keeps the password on the clipboard, e.g. 45s; at most 10m")
	return cmd
}

// mode resolves the output flags before any prompt or file access. --field
// counts as given when set at all, so --field "" is an unknown field rather
// than the default block.
func (o getOptions) mode(fs *pflag.FlagSet) (getMode, error) {
	field := fs.Changed(flagField)
	switch {
	case field && o.json:
		return modeBlock, mutuallyExclusive(flagField, flagJSON)
	case o.json && o.copy:
		return modeBlock, mutuallyExclusive(flagJSON, flagCopy)
	case field && o.show:
		// --field password is already the explicit reveal; --show would be a
		// silent no-op on every other field.
		return modeBlock, mutuallyExclusive(flagShow, flagField)
	case o.copy && o.show:
		// --copy exists to keep the password off the screen.
		return modeBlock, mutuallyExclusive(flagShow, flagCopy)
	case fs.Changed(flagClearAfter) && !o.copy:
		return modeBlock, fmt.Errorf("--%s requires --%s", flagClearAfter, flagCopy)
	case o.copy && (o.clearAfter <= 0 || o.clearAfter > maxClearAfter):
		// No value turns the clear off: the password always leaves the
		// clipboard again.
		return modeBlock, fmt.Errorf("--%s must be greater than 0 and at most 10m", flagClearAfter)
	case o.copy:
		// With --field, the copy is of that field instead of the password.
		return modeCopy, nil
	case field:
		return modeField, nil
	case o.json:
		return modeJSON, nil
	}
	return modeBlock, nil
}

func mutuallyExclusive(a, b string) error {
	return fmt.Errorf("--%s and --%s are mutually exclusive", a, b)
}

// revealed holds the secrets a get prints or copies, opened while the session
// was open. A secret the mode does not print stays zero: it was never
// opened. The caller wipes it once the output is written.
type revealed struct {
	password, notes domain.Secret
	// totp is the one-time code computed for --field totp.
	totp []byte
}

func (r revealed) Wipe() {
	r.password.Wipe()
	r.notes.Wipe()
	clear(r.totp)
}

// needs reports which secrets mode prints (ADR-0006: a command opens exactly
// what it outputs). The block and --json show notes and, with --show, the
// password; --copy copies the password and shows the masked block with notes;
// --field opens only the field it prints, and --copy --field only the field
// it copies.
func (o getOptions) needs(mode getMode, field entryField) (password, notes bool) {
	switch {
	case mode == modeCopy && field == "":
		return true, true
	case mode == modeCopy, mode == modeField:
		return field == fieldPassword, field == fieldNotes || field == fieldTOTP
	}
	return o.show, true
}

// fetchEntry unlocks the vault, finds name and opens the secrets asked for.
// The master password, the agent's key and the session key are wiped when it
// returns, so nothing the caller prints or copies can precede the wipe; the
// caller wipes what it returns.
func fetchEntry(cmd *cobra.Command, d Deps, path string, secrets *secretSource, name domain.Name, password, notes bool) (domain.Entry, revealed, error) {
	sess, wipe, err := openVault(cmd.Context(), d, path, secrets)
	if err != nil {
		return domain.Entry{}, revealed{}, err
	}
	defer wipe()
	e, err := findEntry(sess, path, name)
	if err != nil {
		return domain.Entry{}, revealed{}, err
	}
	var r revealed
	if password {
		if r.password, err = sess.Reveal(e, domain.FieldPassword); err != nil {
			return domain.Entry{}, revealed{}, vaultFailure(err, path)
		}
	}
	if notes {
		if r.notes, err = sess.Reveal(e, domain.FieldNotes); err != nil {
			r.Wipe()
			return domain.Entry{}, revealed{}, vaultFailure(err, path)
		}
	}
	return e, r, nil
}

func parseEntryField(s string) (entryField, error) {
	for _, f := range entryFields() {
		if string(f) == s {
			return f, nil
		}
	}
	return "", fmt.Errorf("unknown field %q; valid fields: %s", s, fieldNames())
}

func fieldNames() string {
	fields := entryFields()
	names := make([]string, len(fields))
	for i, f := range fields {
		names[i] = string(f)
	}
	return strings.Join(names, ", ")
}

// writeField prints one bare value and a newline; an empty value is just the
// newline, and multi-line notes are printed raw.
func writeField(w io.Writer, e domain.Entry, r revealed, f entryField) error {
	// Two writes, so the value is never copied into a concatenated string.
	if _, err := w.Write(f.bytes(e, r)); err != nil {
		return fmt.Errorf("write field: %w", err)
	}
	if _, err := io.WriteString(w, "\n"); err != nil {
		return fmt.Errorf("write field: %w", err)
	}
	return nil
}

// bytes is f's value for printing: a secret straight from its opened buffer,
// never through a string; any other field as text.
func (f entryField) bytes(e domain.Entry, r revealed) []byte {
	switch f {
	case fieldPassword:
		return r.password.Bytes()
	case fieldNotes:
		return r.notes.Bytes()
	case fieldTOTP:
		return r.totp
	}
	return []byte(f.value(e))
}

// value is the one place a non-secret entry attribute is formatted as text:
// the block, --field and both JSON shapes all take it from here. Secrets are
// never strings here; see bytes. f is one of entryFields other than password
// and notes.
func (f entryField) value(e domain.Entry) string {
	switch f {
	case fieldUsername:
		return e.Username()
	case fieldURL:
		return e.URL()
	case fieldKind:
		return string(e.Kind())
	case fieldName:
		return e.Name().String()
	case fieldCreated:
		return e.CreatedAt().UTC().Format(time.RFC3339)
	case fieldUpdated:
		return e.UpdatedAt().UTC().Format(time.RFC3339)
	case fieldExpires:
		return e.ExpiresOn().String()
	}
	panic("unknown entry field " + string(f))
}

// passwordMask stands for the password wherever it is not shown; its fixed
// width never reveals the length.
const passwordMask = "********"

// passwordBytes is the Password line's value: the opened password with
// --show, else the mask.
func passwordBytes(r revealed, show bool) []byte {
	if show {
		return r.password.Bytes()
	}
	return []byte(passwordMask)
}

// writeEntry prints the spec's key/value block with labels padded to 10
// columns and timestamps in RFC 3339 UTC. Secret rows are written from their
// buffers, not formatted into strings.
func writeEntry(w io.Writer, e domain.Entry, r revealed, show bool) error {
	rows := []struct {
		label string
		value []byte
	}{
		{"Name:", []byte(fieldName.value(e))},
		{"Kind:", []byte(fieldKind.value(e))},
		{"Username:", []byte(fieldUsername.value(e))},
		{"Password:", passwordBytes(r, show)},
		{"URL:", []byte(fieldURL.value(e))},
		{"Notes:", r.notes.Bytes()},
		{"Created:", []byte(fieldCreated.value(e))},
		{"Updated:", []byte(fieldUpdated.value(e))},
		{"Expires:", []byte(fieldExpires.value(e))},
	}
	for _, row := range rows {
		if _, err := fmt.Fprintf(w, "%-10s", row.label); err != nil {
			return err
		}
		if _, err := w.Write(row.value); err != nil {
			return err
		}
		if _, err := io.WriteString(w, "\n"); err != nil {
			return err
		}
	}
	return nil
}

// noteIfExpired tells on stderr that e is past its expiry date, as of the
// clock's local day; stdout, the exit code and the output are unchanged, so
// scripts reading a field are not affected.
func noteIfExpired(d Deps, e domain.Entry) {
	if e.ExpiredBy(today(d)) {
		fmt.Fprintf(d.Streams.Err, "%s: note: %q expired after %s\n", programName, e.Name().String(), e.ExpiresOn())
	}
}

// entryWriter is how get shows the block: the pretty card on a terminal, the
// plain labelled block anywhere else.
func entryWriter(d Deps) func(io.Writer, domain.Entry, revealed, bool) error {
	if d.Pretty {
		now := d.Clock()
		return func(w io.Writer, e domain.Entry, r revealed, show bool) error {
			return writePrettyEntry(w, e, r, show, domain.DateOf(now), prettyOneTime(r.notes.Bytes(), now))
		}
	}
	return writeEntry
}

// currentTOTP computes --field totp: the code for now from the TOTP secret in
// e's notes. On a terminal, stderr says how long it stays valid; stdout gets
// only the code.
func currentTOTP(d Deps, e domain.Entry, r revealed) ([]byte, error) {
	code, left, err := totpCode(r.notes.Bytes(), d.Clock())
	switch {
	case errors.Is(err, errNoTOTP):
		return nil, fmt.Errorf("entry %q has no TOTP secret in its notes (a line \"TOTP: <secret>\" or an otpauth://totp/ URI)", e.Name().String())
	case err != nil:
		return nil, fmt.Errorf("the TOTP secret in the notes of %q is unusable: %w", e.Name().String(), err)
	}
	if d.Pretty {
		fmt.Fprintf(d.Streams.Err, "valid for %s more\n", shortDuration(left.Round(time.Second)))
	}
	return []byte(code), nil
}
