package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"nook/internal/adapters/cli/render"
	"nook/internal/adapters/transfer"
	"nook/internal/app"
	"nook/internal/domain"
)

const (
	flagOnDuplicate = "on-duplicate"
	flagDryRun      = "dry-run"
)

type importOptions struct {
	onDuplicate string
	dryRun      bool
}

func (o importOptions) policy() (app.DuplicatePolicy, error) {
	switch o.onDuplicate {
	case "rename":
		return app.DuplicateRename, nil
	case "skip":
		return app.DuplicateSkip, nil
	case "fail":
		return app.DuplicateFail, nil
	}
	return 0, fmt.Errorf("--%s must be rename, skip or fail", flagOnDuplicate)
}

func newImportCommand(env *commandEnv) *cobra.Command {
	var opts importOptions
	cmd := &cobra.Command{
		Use:   "import <file.csv>",
		Short: "Import entries from a CSV export of another password manager",
		Long: "Import entries from a CSV export: Chrome, Edge, Firefox, Safari, Bitwarden, KeePassXC,\n" +
			"1Password, LastPass or nook export. Columns are matched by their header names.\n" +
			"Rows without a password are skipped; an entry identical to a stored one is not added again.\n" +
			"Nothing is saved unless every row is valid.",
		Args: cobra.ExactArgs(1),
		RunE: action(func(cmd *cobra.Command, args []string) error {
			file := args[0]
			policy, err := opts.policy()
			if err != nil {
				return usageError{err: err}
			}
			records, report, err := readImport(env.OpenImport, file)
			if err != nil {
				return err
			}
			items, err := importItems(records)
			if err != nil {
				return err
			}
			defer wipeItems(items)
			sess, path, err := env.unlockVault(cmd.Context())
			if err != nil {
				return err
			}
			defer sess.Wipe()
			plan, err := sess.PlanImport(items, policy)
			if err != nil {
				return importPlanFailure(err, path)
			}
			if !opts.dryRun {
				if err := sess.Import(cmd.Context(), plan); err != nil {
					return vaultFailure(err, path)
				}
			}
			if err := printImport(env.Streams.Out, plan, path, opts.dryRun); err != nil {
				return err
			}
			noteImport(env.Streams.Err, report, file)
			return nil
		}),
	}
	cmd.Flags().StringVar(&opts.onDuplicate, flagOnDuplicate, "rename",
		"what to do with a row whose name another entry has: rename (add it as \"name (2)\"), skip, or fail")
	cmd.Flags().BoolVar(&opts.dryRun, flagDryRun, false, "show what would be imported and save nothing")
	return cmd
}

// readImport parses the file before any prompt, so a wrong path or a broken
// file fails before the user types the master password.
func readImport(open func(path string) (io.ReadCloser, error), file string) ([]transfer.Record, transfer.Report, error) {
	f, err := open(file)
	if err != nil {
		return nil, transfer.Report{}, runError{err: fmt.Errorf("open %s: %w", file, err)}
	}
	defer f.Close()
	records, report, err := transfer.ReadCSV(f)
	if err != nil {
		return nil, transfer.Report{}, usageError{err: fmt.Errorf("%s: %w", file, err)}
	}
	return records, report, nil
}

// importItems converts each record through the domain constructors; an
// invalid value is a usage error naming its row.
func importItems(records []transfer.Record) ([]app.ImportItem, error) {
	items := make([]app.ImportItem, 0, len(records))
	for _, r := range records {
		origin := "row " + strconv.Itoa(r.Row)
		draft, err := draftOf(r)
		if err != nil {
			wipeItems(items)
			return nil, usageError{err: fmt.Errorf("%s: %w", origin, err)}
		}
		items = append(items, app.ImportItem{Draft: draft, Origin: origin})
	}
	return items, nil
}

func draftOf(r transfer.Record) (app.EntryDraft, error) {
	name, err := domain.NewName(r.Name)
	if err != nil {
		return app.EntryDraft{}, err
	}
	kind, err := domain.ParseKind(r.Kind)
	if err != nil {
		return app.EntryDraft{}, err
	}
	expires, err := domain.ParseDate(r.Expires)
	if err != nil {
		return app.EntryDraft{}, err
	}
	// The CSV reader made strings already; these Secrets are copies the
	// command wipes once the import is saved.
	pw, err := domain.NewPassword([]byte(r.Password))
	if err != nil {
		return app.EntryDraft{}, err
	}
	notes, err := domain.NewNotes([]byte(r.Notes))
	if err != nil {
		pw.Wipe()
		return app.EntryDraft{}, err
	}
	return app.EntryDraft{Name: name, Kind: kind, Username: r.Username, Password: pw, URL: r.URL, Notes: notes, ExpiresOn: expires}, nil
}

// wipeItems wipes every import item's secrets.
func wipeItems(items []app.ImportItem) {
	for _, it := range items {
		it.Draft.Password.Wipe()
		it.Draft.Notes.Wipe()
	}
}

// importPlanFailure keeps PlanImport's row prefix; a clash under
// --on-duplicate fail is a runtime failure, an invalid row a usage error.
func importPlanFailure(err error, path string) error {
	if errors.Is(err, domain.ErrDuplicate) {
		return err
	}
	return vaultFailure(err, path)
}

func printImport(w io.Writer, plan app.ImportPlan, path string, dryRun bool) error {
	var b strings.Builder
	verb := "Imported"
	if dryRun {
		verb = "Would import"
	}
	fmt.Fprintf(&b, "%s %s into %s", verb, render.Count(len(plan.Add), "entry", "entries"), path)
	var extra []string
	if n := len(plan.Present); n > 0 {
		extra = append(extra, fmt.Sprintf("%d already present", n))
	}
	if n := len(plan.Skipped); n > 0 {
		extra = append(extra, fmt.Sprintf("%d skipped because the name is taken", n))
	}
	if len(extra) > 0 {
		fmt.Fprintf(&b, " (%s)", strings.Join(extra, ", "))
	}
	b.WriteString(".\n")
	for _, r := range plan.Renamed {
		fmt.Fprintf(&b, "  %q added as %q\n", r.From.String(), r.To.String())
	}
	if dryRun {
		b.WriteString("Nothing was saved.\n")
	}
	return printResult(w, "%s", b.String())
}

// noteImport tells, on stderr, what the file held that was not imported, and
// that the file itself is plaintext.
func noteImport(w io.Writer, r transfer.Report, file string) {
	if len(r.NoPassword) > 0 {
		rows := make([]string, len(r.NoPassword))
		for i, n := range r.NoPassword {
			rows[i] = strconv.Itoa(n)
		}
		notef(w, "skipped %s without a password: %s", render.Plural(len(rows), "row", "rows"), strings.Join(rows, ", "))
	}
	if len(r.Ignored) > 0 {
		notef(w, "ignored %s: %s", render.Plural(len(r.Ignored), "column", "columns"), strings.Join(r.Ignored, ", "))
	}
	if r.TOTPInNotes > 0 {
		notef(w, "kept %s in the notes", render.Count(r.TOTPInNotes, "one-time-password secret", "one-time-password secrets"))
	}
	warnPlaintextFile(w, file)
}

func newExportCommand(env *commandEnv) *cobra.Command {
	return &cobra.Command{
		Use:   "export <file.csv>",
		Short: "Export every entry, passwords included, to a new owner-only CSV file",
		Long: "Export every entry, passwords and notes included, to a new CSV file that only you can read.\n" +
			"It always asks for the master password, never the unlock agent's key, and never overwrites a file.\n" +
			"The file is plain text: import it elsewhere, then delete it.",
		Args: cobra.ExactArgs(1),
		RunE: action(func(cmd *cobra.Command, args []string) error {
			file := args[0]
			path, err := env.vaultPath()
			if err != nil {
				return err
			}
			// Like passwd: a bulk plaintext copy needs the master password, so
			// holding the agent's key is not enough.
			sess, mp, err := env.openWithMasterPassword(cmd.Context(), path)
			if err != nil {
				return err
			}
			mp.Wipe()
			defer sess.Wipe()
			entries := sess.List(app.ListFilter{})
			var csv bytes.Buffer
			defer func() { clear(csv.Bytes()[:csv.Cap()]) }()
			records, err := exportRecords(sess, entries)
			if err != nil {
				return vaultFailure(err, path)
			}
			if err := transfer.WriteCSV(&csv, records); err != nil {
				return fmt.Errorf("encode export: %w", err)
			}
			if err := env.WritePrivate(file, csv.Bytes()); err != nil {
				if errors.Is(err, fs.ErrExist) {
					return fmt.Errorf("%s already exists; export never overwrites a file", file)
				}
				return err
			}
			if err := printResult(env.Streams.Out, "Exported %s to %s\n", render.Count(len(entries), "entry", "entries"), file); err != nil {
				return err
			}
			warnPlaintextFile(env.Streams.Err, file)
			return nil
		}),
	}
}

// exportRecords opens every entry's secrets, the one command that does by
// design: the export is a plain-text copy of everything.
func exportRecords(sess *app.Session, entries []domain.Entry) ([]transfer.Record, error) {
	records := make([]transfer.Record, len(entries))
	for i, e := range entries {
		pw, err := sess.Reveal(e, domain.FieldPassword)
		if err != nil {
			return nil, err
		}
		notes, err := sess.Reveal(e, domain.FieldNotes)
		if err != nil {
			pw.Wipe()
			return nil, err
		}
		records[i] = transfer.Record{
			Name: e.Name().String(), Kind: string(e.Kind()), Username: e.Username(),
			Password: string(pw.Bytes()), URL: e.URL(), Notes: string(notes.Bytes()), Expires: e.ExpiresOn().String(),
		}
		pw.Wipe()
		notes.Wipe()
	}
	return records, nil
}

func warnPlaintextFile(w io.Writer, file string) {
	warnf(w, "%s holds your passwords in plain text; delete it when you are done", file)
}
