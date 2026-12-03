package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

func newAuditCommand(d Deps, locator vaultLocator, secrets *secretSource) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Check the vault offline for reused or short passwords and expired entries",
		Long: "Check the vault for passwords shared by several entries, passwords shorter than " +
			fmt.Sprint(app.ShortPasswordBelow) + " characters, and entries past their expiry date.\n" +
			"Only site and other entries' passwords are checked: cards hold PINs and notes hold text. " +
			"Expiry is checked for every kind.\n" +
			"Passwords are compared in memory and never printed; nothing leaves your computer.",
		Args: cobra.NoArgs,
		RunE: action(func(cmd *cobra.Command, _ []string) error {
			path, err := locator.resolve()
			if err != nil {
				return err
			}
			sess, wipe, err := openVault(cmd.Context(), d, path, secrets)
			if err != nil {
				return err
			}
			defer wipe()
			r, err := sess.Audit()
			if err != nil {
				return vaultFailure(err, path)
			}
			if asJSON {
				return encodeJSON(d.Streams.Out, auditJSONOf(r))
			}
			return printAudit(d.Streams.Out, r)
		}),
	}
	cmd.Flags().BoolVar(&asJSON, flagJSON, false, "print the findings as one JSON object on one line")
	return cmd
}

// printAudit writes the report for a person: what was checked, then each
// kind of finding under its own heading, or that there is nothing to fix.
func printAudit(w io.Writer, r app.AuditReport) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Checked %d %s.\n", r.Checked, plural(r.Checked, "password", "passwords"))
	if r.Clean() {
		b.WriteString("No problems found.\n")
		return printResult(w, "%s", b.String())
	}
	if len(r.Reused) > 0 {
		b.WriteString("\nReused passwords (each line shares one password):\n")
		for _, g := range r.Reused {
			fmt.Fprintf(&b, "  %s\n", joinNames(g))
		}
	}
	if len(r.Short) > 0 {
		fmt.Fprintf(&b, "\nShort passwords (under %d characters):\n", app.ShortPasswordBelow)
		for _, n := range r.Short {
			fmt.Fprintf(&b, "  %s\n", n)
		}
	}
	if len(r.Expired) > 0 {
		b.WriteString("\nExpired:\n")
		for _, e := range r.Expired {
			fmt.Fprintf(&b, "  %s (expired after %s)\n", e.Name(), e.ExpiresOn())
		}
	}
	return printResult(w, "%s", b.String())
}

func joinNames(ns []domain.Name) string {
	s := make([]string, len(ns))
	for i, n := range ns {
		s[i] = n.String()
	}
	return strings.Join(s, ", ")
}

// auditJSON is audit --json's object. Every key is always present, with []
// rather than null for no findings.
type auditJSON struct {
	Checked int                `json:"checked"`
	Reused  [][]string         `json:"reused"`
	Short   []string           `json:"short"`
	Expired []expiredEntryJSON `json:"expired"`
}

type expiredEntryJSON struct {
	Name    string `json:"name"`
	Expires string `json:"expires"`
}

func auditJSONOf(r app.AuditReport) auditJSON {
	j := auditJSON{Checked: r.Checked, Reused: [][]string{}, Short: []string{}, Expired: []expiredEntryJSON{}}
	for _, g := range r.Reused {
		group := make([]string, len(g))
		for i, n := range g {
			group[i] = n.String()
		}
		j.Reused = append(j.Reused, group)
	}
	for _, n := range r.Short {
		j.Short = append(j.Short, n.String())
	}
	for _, e := range r.Expired {
		j.Expired = append(j.Expired, expiredEntryJSON{Name: e.Name().String(), Expires: e.ExpiresOn().String()})
	}
	return j
}
