package cli

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

const (
	noEntries = "No entries."
	// updatedLayout shows only the day of the last change; the full
	// timestamp is in get.
	updatedLayout = "2006-01-02"
)

type listOptions struct {
	kind     string
	json     bool
	expiring int
}

const (
	flagExpiring = "expiring"
	// maxExpiringDays keeps --expiring to a sensible horizon: 100 years.
	maxExpiringDays = 36500
)

func newListCommand(d Deps, locator vaultLocator, secrets *secretSource) *cobra.Command {
	var opts listOptions
	cmd := &cobra.Command{
		Use:   "list [query]",
		Short: "List entries as a table, optionally only those whose name, username or URL contains query; passwords are never shown",
		Args:  cobra.MaximumNArgs(1),
		RunE: action(func(cmd *cobra.Command, args []string) error {
			filter, err := opts.filter(cmd.Flags(), d.Clock)
			if err != nil {
				return usageError{err: err}
			}
			if len(args) == 1 {
				filter.Query = args[0]
			}
			path, err := locator.resolve()
			if err != nil {
				return err
			}
			entries, err := loadEntries(cmd, d, path, secrets, filter)
			if err != nil {
				return err
			}
			if opts.json {
				return writeEntriesJSON(d.Streams.Out, entries)
			}
			if d.Pretty && len(entries) > 0 {
				return writePrettyTable(d.Streams.Out, entries, today(d))
			}
			return printListing(d.Streams.Out, d.Streams.Err, entries)
		}),
	}
	cmd.Flags().StringVar(&opts.kind, flagKind, "", "only list entries of this kind: site, card, note or other")
	cmd.Flags().BoolVar(&opts.json, flagJSON, false,
		"print the entries as one JSON array ([] when none), without passwords or notes")
	cmd.Flags().IntVar(&opts.expiring, flagExpiring, 0,
		"only list entries that expire within this many days, expired ones included (0: expired or expiring today)")
	return cmd
}

// filter converts --kind and --expiring before any prompt or file access. An
// empty --kind lists every kind; --expiring, when given, keeps the entries
// whose expiry date is at most that many days after today, the clock's local
// day.
func (o listOptions) filter(fs *pflag.FlagSet, clock app.Clock) (app.ListFilter, error) {
	var f app.ListFilter
	if o.kind != "" {
		kind, err := domain.ParseKind(o.kind)
		if err != nil {
			return app.ListFilter{}, err
		}
		f.Kind = kind
	}
	if fs.Changed(flagExpiring) {
		if o.expiring < 0 || o.expiring > maxExpiringDays {
			return app.ListFilter{}, fmt.Errorf("--%s must be 0 to %d days", flagExpiring, maxExpiringDays)
		}
		f.ExpiresBy = domain.DateOf(clock()).AddDays(o.expiring)
	}
	return f, nil
}

// loadEntries unlocks the vault and returns the entries filter matches; every
// secret is wiped before it returns.
func loadEntries(cmd *cobra.Command, d Deps, path string, secrets *secretSource, filter app.ListFilter) ([]domain.Entry, error) {
	sess, wipe, err := openVault(cmd.Context(), d, path, secrets)
	if err != nil {
		return nil, err
	}
	defer wipe()
	return sess.List(filter), nil
}

// printListing writes the table, or the No entries. notice when there is
// nothing to list.
func printListing(out, notice io.Writer, entries []domain.Entry) error {
	// The notice goes to stderr so a pipe reading stdout sees an empty table.
	if len(entries) == 0 {
		if _, err := fmt.Fprintln(notice, noEntries); err != nil {
			return fmt.Errorf("write notice: %w", err)
		}
		return nil
	}
	if err := writeTable(out, entries); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	return nil
}

// writeTable prints the entries under a NAME KIND USERNAME UPDATED EXPIRES
// header. It deliberately has no password column.
func writeTable(w io.Writer, entries []domain.Entry) error {
	var buf bytes.Buffer
	tw := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tKIND\tUSERNAME\tUPDATED\tEXPIRES")
	for _, e := range entries {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			e.Name(), e.Kind(), e.Username(), e.UpdatedAt().UTC().Format(updatedLayout), e.ExpiresOn())
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := io.WriteString(w, trimTrailingSpace(buf.String()))
	return err
}

// trimTrailingSpace drops the padding tabwriter leaves after an empty last
// cell, such as a blank expiry.
func trimTrailingSpace(table string) string {
	lines := strings.Split(table, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " ")
	}
	return strings.Join(lines, "\n")
}
