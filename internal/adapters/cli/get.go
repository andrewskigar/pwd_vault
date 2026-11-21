package cli

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"save_pwd/internal/app"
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
)

// entryFields is the --field vocabulary in the order help and errors list it.
func entryFields() []entryField {
	return []entryField{
		fieldPassword, fieldUsername, fieldURL, fieldNotes, fieldKind,
		fieldName, fieldCreated, fieldUpdated, fieldExpires,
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
			var field entryField
			if mode == modeField {
				if field, err = parseEntryField(opts.field); err != nil {
					return usageError{err: err}
				}
			}
			path, err := locator.resolve()
			if err != nil {
				return err
			}
			e, err := fetchEntry(cmd, d, path, secrets, name)
			if err != nil {
				return err
			}
			switch mode {
			case modeBlock:
				if err := writeEntry(d.Streams.Out, e, opts.passwordText(e.Password())); err != nil {
					return fmt.Errorf("write entry: %w", err)
				}
			case modeField:
				return writeField(d.Streams.Out, e, field)
			case modeJSON:
				return writeEntryJSON(d.Streams.Out, e, opts.passwordText(e.Password()))
			case modeCopy:
				return newPasswordCopy(d).run(cmd.Context(), e, opts.clearAfter)
			}
			return nil
		}),
	}
	cmd.Flags().BoolVar(&opts.show, flagShow, false, "print the password in clear text")
	cmd.Flags().StringVar(&opts.field, flagField, "",
		"print only this field's value: "+fieldNames()+"; password is printed in clear text")
	cmd.Flags().BoolVar(&opts.json, flagJSON, false,
		"print the entry as one JSON object, with the password masked unless --show")
	cmd.Flags().BoolVar(&opts.copy, flagCopy, false,
		"copy the password to the clipboard and clear it after --clear-after")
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
	case field && o.copy:
		return modeBlock, mutuallyExclusive(flagField, flagCopy)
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
	case field:
		return modeField, nil
	case o.json:
		return modeJSON, nil
	case o.copy:
		return modeCopy, nil
	}
	return modeBlock, nil
}

func mutuallyExclusive(a, b string) error {
	return fmt.Errorf("--%s and --%s are mutually exclusive", a, b)
}

// fetchEntry unlocks the vault and finds name. The master password is wiped
// when it returns, so nothing the caller prints can precede the wipe.
func fetchEntry(cmd *cobra.Command, d Deps, path string, secrets *secretSource, name domain.Name) (domain.Entry, error) {
	mp, err := secrets.master()
	if err != nil {
		return domain.Entry{}, err
	}
	defer mp.Wipe()
	store := d.NewStore(path)
	e, err := app.NewService(store, d.Clock).Get(cmd.Context(), mp, name)
	// Before the error is handled: Exposed is false unless the unlock
	// succeeded, so only a found or missing entry can follow a warning.
	warnIfExposed(d.Streams.Err, store, path)
	if err != nil {
		return domain.Entry{}, entryFailure(err, path, name)
	}
	return e, nil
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
func writeField(w io.Writer, e domain.Entry, f entryField) error {
	v, err := f.value(e)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(w, v+"\n"); err != nil {
		return fmt.Errorf("write field: %w", err)
	}
	return nil
}

// value is the field in the same format as the block. Only the password
// field reveals a secret.
func (f entryField) value(e domain.Entry) (string, error) {
	switch f {
	case fieldPassword:
		return e.Password().Reveal(), nil
	case fieldUsername:
		return e.Username(), nil
	case fieldURL:
		return e.URL(), nil
	case fieldNotes:
		return e.Notes(), nil
	case fieldKind:
		return string(e.Kind()), nil
	case fieldName:
		return e.Name().String(), nil
	case fieldCreated:
		return e.CreatedAt().UTC().Format(time.RFC3339), nil
	case fieldUpdated:
		return e.UpdatedAt().UTC().Format(time.RFC3339), nil
	case fieldExpires:
		return e.ExpiresOn().String(), nil
	}
	return "", fmt.Errorf("unknown field %q", string(f))
}

// passwordText is the Password line's value: the mask unless --show.
func (o getOptions) passwordText(pw domain.Password) string {
	if o.show {
		return pw.Reveal()
	}
	return pw.String()
}

// writeEntry prints the spec's key/value block with labels padded to 10
// columns and timestamps in RFC 3339 UTC.
func writeEntry(w io.Writer, e domain.Entry, password string) error {
	rows := [][2]string{
		{"Name:", e.Name().String()},
		{"Kind:", string(e.Kind())},
		{"Username:", e.Username()},
		{"Password:", password},
		{"URL:", e.URL()},
		{"Notes:", e.Notes()},
		{"Created:", e.CreatedAt().UTC().Format(time.RFC3339)},
		{"Updated:", e.UpdatedAt().UTC().Format(time.RFC3339)},
		{"Expires:", e.ExpiresOn().String()},
	}
	for _, r := range rows {
		if _, err := fmt.Fprintf(w, "%-10s%s\n", r[0], r[1]); err != nil {
			return err
		}
	}
	return nil
}
