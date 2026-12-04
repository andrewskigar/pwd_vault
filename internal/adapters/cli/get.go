package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"nook/internal/adapters/cli/render"
	"nook/internal/adapters/cli/totp"
	"nook/internal/domain"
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

func newGetCommand(env *commandEnv) *cobra.Command {
	var opts getOptions
	cmd := &cobra.Command{
		Use:   "get <name>",
		Short: "Print an entry, with the password masked unless --show",
		Args:  cobra.ExactArgs(1),
		RunE: action(func(cmd *cobra.Command, args []string) error {
			name, err := parseNameArg(args[0])
			if err != nil {
				return err
			}
			mode, field, err := opts.parse(cmd.Flags())
			if err != nil {
				return usageError{err: err}
			}
			e, r, err := fetchEntry(cmd.Context(), env, name, opts.secretsShown(mode, field))
			if err != nil {
				return err
			}
			defer r.Wipe()
			noteIfExpired(env, e)
			if field == render.FieldTOTP {
				if r.TOTP, err = currentTOTP(env, e, r); err != nil {
					return err
				}
			}
			out := env.Streams.Out
			switch mode {
			case modeField:
				if err := render.WriteLine(out, field.Bytes(e, r)); err != nil {
					return fmt.Errorf("write field: %w", err)
				}
			case modeJSON:
				return render.EntryJSON(out, e, r, opts.show)
			case modeCopy:
				return newClipboardCopy(env).run(cmd.Context(), e, r, field, opts.clearAfter)
			default:
				if err := env.view().Entry(out, e, r, opts.show); err != nil {
					return fmt.Errorf("write entry: %w", err)
				}
			}
			return nil
		}),
	}
	cmd.Flags().BoolVar(&opts.show, flagShow, false, "print the password in clear text")
	cmd.Flags().StringVar(&opts.field, flagField, "",
		"print only this field's value, or copy it with --copy: "+render.FieldNames()+"; password is printed in clear text")
	cmd.Flags().BoolVar(&opts.json, flagJSON, false,
		"print the entry as one JSON object, with the password masked unless --show")
	cmd.Flags().BoolVar(&opts.copy, flagCopy, false,
		"copy the password (or the --field value) to the clipboard and clear it after --clear-after")
	cmd.Flags().DurationVar(&opts.clearAfter, flagClearAfter, defaultClearAfter,
		"how long --copy keeps the password on the clipboard, e.g. 45s; at most 10m")
	return cmd
}

// parse resolves the output flags before any prompt or file access: the mode
// and, when --field was given, the field it prints or copies.
func (o getOptions) parse(fs *pflag.FlagSet) (getMode, render.Field, error) {
	mode, err := o.mode(fs)
	if err != nil || !fs.Changed(flagField) {
		return mode, "", err
	}
	field, err := render.ParseField(o.field)
	return mode, field, err
}

// mode checks the flag combination. --field counts as given when set at all,
// so --field "" is an unknown field rather than the default block.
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
		return modeCopy, nil
	case field:
		return modeField, nil
	case o.json:
		return modeJSON, nil
	}
	return modeBlock, nil
}

// secretsToOpen names which secrets a get opens: exactly those it prints or
// copies (ADR-0006).
type secretsToOpen struct{ password, notes bool }

// secretsShown is what mode outputs. The block and --json show notes and,
// with --show, the password; --copy copies the password and shows the masked
// block with notes; --field opens only the field it prints, and --copy
// --field only the field it copies.
func (o getOptions) secretsShown(mode getMode, field render.Field) secretsToOpen {
	switch {
	case mode == modeCopy && field == "":
		return secretsToOpen{password: true, notes: true}
	case mode == modeCopy, mode == modeField:
		return secretsToOpen{
			password: field == render.FieldPassword,
			notes:    field == render.FieldNotes || field == render.FieldTOTP,
		}
	}
	return secretsToOpen{password: o.show, notes: true}
}

// fetchEntry unlocks the vault, finds name and opens the secrets asked for.
// The master password, the agent's key and the session key are wiped when it
// returns, so nothing the caller prints or copies can precede the wipe; the
// caller wipes what it returns.
func fetchEntry(ctx context.Context, env *commandEnv, name domain.Name, open secretsToOpen) (domain.Entry, render.Revealed, error) {
	sess, path, err := env.unlockVault(ctx)
	if err != nil {
		return domain.Entry{}, render.Revealed{}, err
	}
	defer sess.Wipe()
	e, err := findEntry(sess, path, name)
	if err != nil {
		return domain.Entry{}, render.Revealed{}, err
	}
	var r render.Revealed
	if open.password {
		if r.Password, err = sess.Reveal(e, domain.FieldPassword); err != nil {
			return domain.Entry{}, render.Revealed{}, vaultFailure(err, path)
		}
	}
	if open.notes {
		if r.Notes, err = sess.Reveal(e, domain.FieldNotes); err != nil {
			r.Wipe()
			return domain.Entry{}, render.Revealed{}, vaultFailure(err, path)
		}
	}
	return e, r, nil
}

// noteIfExpired tells on stderr that e is past its expiry date, as of the
// clock's local day; stdout and the exit code are unchanged, so scripts
// reading a field are not affected.
func noteIfExpired(env *commandEnv, e domain.Entry) {
	if e.ExpiredBy(env.today()) {
		notef(env.Streams.Err, "%q expired after %s", e.Name().String(), e.ExpiresOn())
	}
}

// currentTOTP computes --field totp: the code for now from the TOTP secret in
// e's notes. On a terminal, stderr says how long it stays valid; stdout gets
// only the code.
func currentTOTP(env *commandEnv, e domain.Entry, r render.Revealed) ([]byte, error) {
	code, left, err := totp.CodeFromNotes(r.Notes.Bytes(), env.Clock())
	switch {
	case errors.Is(err, totp.ErrNoSecret):
		return nil, fmt.Errorf("entry %q has no TOTP secret in its notes (a line \"TOTP: <secret>\" or an otpauth://totp/ URI)", e.Name().String())
	case err != nil:
		return nil, fmt.Errorf("the TOTP secret in the notes of %q is unusable: %w", e.Name().String(), err)
	}
	if env.Pretty {
		fmt.Fprintf(env.Streams.Err, "valid for %s more\n", render.ShortDuration(left.Round(time.Second)))
	}
	return []byte(code), nil
}
