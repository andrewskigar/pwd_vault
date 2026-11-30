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

	"save_pwd/internal/adapters/transfer"
	"save_pwd/internal/app"
	"save_pwd/internal/domain"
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

func newImportCommand(d Deps, locator vaultLocator, secrets *secretSource) *cobra.Command {
	var opts importOptions
	cmd := &cobra.Command{
		Use:   "import <file.csv>",
		Short: "Import entries from a CSV export of another password manager",
		Long: "Import entries from a CSV export: Chrome, Edge, Firefox, Safari, Bitwarden, KeePassXC,\n" +
			"1Password, LastPass or save_pwd export. Columns are matched by their header names.\n" +
			"Rows without a password are skipped; an entry identical to a stored one is not added again.\n" +
			"Nothing is saved unless every row is valid.",
		Args: cobra.ExactArgs(1),
		RunE: action(func(cmd *cobra.Command, args []string) error {
			policy, err := opts.policy()
			if err != nil {
				return usageError{err: err}
			}
			records, report, err := readImport(d, args[0])
			if err != nil {
				return err
			}
			items, err := importItems(records)
			if err != nil {
				return err
			}
			defer wipeItems(items)
			path, err := locator.resolve()
			if err != nil {
				return err
			}
			sess, wipe, err := openVault(cmd.Context(), d, path, secrets)
			if err != nil {
				return err
			}
			defer wipe()
			plan, err := sess.PlanImport(items, policy)
			if err != nil {
				return entryFailureFromImport(err, path)
			}
			if !opts.dryRun {
				if err := sess.Import(cmd.Context(), plan); err != nil {
					return vaultFailure(err, path)
				}
			}
			if err := printImport(d.Streams.Out, plan, path, opts.dryRun); err != nil {
				return err
			}
			noteImport(d.Streams.Err, report, args[0])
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
func readImport(d Deps, file string) ([]transfer.Record, transfer.Report, error) {
	f, err := d.OpenImport(file)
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

// entryFailureFromImport keeps PlanImport's row prefix; a clash under
// --on-duplicate fail is a runtime failure, an invalid row a usage error.
func entryFailureFromImport(err error, path string) error {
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
	fmt.Fprintf(&b, "%s %d %s into %s", verb, len(plan.Add), plural(len(plan.Add), "entry", "entries"), path)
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
		fmt.Fprintf(w, "%s: note: skipped %s without a password: %s\n", programName,
			plural(len(rows), "row", "rows"), strings.Join(rows, ", "))
	}
	if len(r.Ignored) > 0 {
		fmt.Fprintf(w, "%s: note: ignored %s: %s\n", programName,
			plural(len(r.Ignored), "column", "columns"), strings.Join(r.Ignored, ", "))
	}
	if r.TOTPInNotes > 0 {
		fmt.Fprintf(w, "%s: note: kept %d one-time-password %s in the notes\n", programName,
			r.TOTPInNotes, plural(r.TOTPInNotes, "secret", "secrets"))
	}
	fmt.Fprintf(w, "%s: warning: %s holds your passwords in plain text; delete it when you are done\n", programName, file)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func newExportCommand(d Deps, locator vaultLocator, secrets *secretSource) *cobra.Command {
	return &cobra.Command{
		Use:   "export <file.csv>",
		Short: "Export every entry, passwords included, to a new owner-only CSV file",
		Long: "Export every entry, passwords and notes included, to a new CSV file that only you can read.\n" +
			"It always asks for the master password, never the unlock agent's key, and never overwrites a file.\n" +
			"The file is plain text: import it elsewhere, then delete it.",
		Args: cobra.ExactArgs(1),
		RunE: action(func(cmd *cobra.Command, args []string) error {
			path, err := locator.resolve()
			if err != nil {
				return err
			}
			// Like passwd: a bulk plaintext copy needs the master password, so
			// holding the agent's key is not enough.
			mp, err := secrets.master()
			if err != nil {
				return err
			}
			defer mp.Wipe()
			sess, err := vaultService(d, path).Open(cmd.Context(), app.MasterCredential(mp))
			if err != nil {
				return vaultFailure(err, path)
			}
			defer sess.Wipe()
			entries := sess.List(app.ListFilter{})
			var buf bytes.Buffer
			defer func() { clear(buf.Bytes()[:buf.Cap()]) }()
			records, err := exportRecords(sess, entries)
			if err != nil {
				return vaultFailure(err, path)
			}
			if err := transfer.WriteCSV(&buf, records); err != nil {
				return fmt.Errorf("encode export: %w", err)
			}
			if err := d.WritePrivate(args[0], buf.Bytes()); err != nil {
				if errors.Is(err, fs.ErrExist) {
					return fmt.Errorf("%s already exists; export never overwrites a file", args[0])
				}
				return err
			}
			if err := printResult(d.Streams.Out, "Exported %d %s to %s\n", len(entries), plural(len(entries), "entry", "entries"), args[0]); err != nil {
				return err
			}
			fmt.Fprintf(d.Streams.Err, "%s: warning: %s holds your passwords in plain text; delete it when you are done\n", programName, args[0])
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

// wipeItems wipes every import item's secrets.
func wipeItems(items []app.ImportItem) {
	for _, it := range items {
		it.Draft.Password.Wipe()
		it.Draft.Notes.Wipe()
	}
}
