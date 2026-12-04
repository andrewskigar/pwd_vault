package render

import (
	"fmt"
	"io"
	"strings"

	"nook/internal/app"
)

// Audit writes the report for a person: what was checked, then each kind of
// finding under its own heading, or that there is nothing to fix.
func Audit(w io.Writer, r app.AuditReport) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Checked %s.\n", Count(r.Checked, "password", "passwords"))
	if r.Clean() {
		b.WriteString("No problems found.\n")
	}
	if len(r.Reused) > 0 {
		b.WriteString("\nReused passwords (each line shares one password):\n")
		for _, group := range r.Reused {
			fmt.Fprintf(&b, "  %s\n", strings.Join(nameStrings(group), ", "))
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
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write result: %w", err)
	}
	return nil
}
