package render

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"nook/internal/domain"
)

// View is how get shows one entry and list shows many.
type View interface {
	// Entry writes e with its revealed secrets; the password is masked
	// unless showPassword.
	Entry(w io.Writer, e domain.Entry, r Revealed, showPassword bool) error
	// List writes the entries as a table, or a notice to notice when there
	// are none, so a pipe reading out sees an empty table.
	List(out, notice io.Writer, entries []domain.Entry) error
}

// NewView is the Pretty view for a person at a terminal, else Plain.
func NewView(pretty bool, now time.Time) View {
	if pretty {
		return Pretty{Now: now}
	}
	return Plain{}
}

// Plain is the stable format scripts and pipes read: labelled lines and a
// tab-aligned table, no styling.
type Plain struct{}

const (
	noEntries = "No entries."
	// dayLayout shows only the day of the last change in a table; the full
	// timestamp is in get.
	dayLayout = "2006-01-02"
)

// Entry writes the key/value block: labels padded to 10 columns, timestamps
// in RFC 3339 UTC.
func (Plain) Entry(w io.Writer, e domain.Entry, r Revealed, showPassword bool) error {
	rows := []struct {
		label string
		value []byte
	}{
		{"Name:", FieldName.Bytes(e, r)},
		{"Kind:", FieldKind.Bytes(e, r)},
		{"Username:", FieldUsername.Bytes(e, r)},
		{"Password:", r.passwordOrMask(showPassword)},
		{"URL:", FieldURL.Bytes(e, r)},
		{"Notes:", r.Notes.Bytes()},
		{"Created:", FieldCreated.Bytes(e, r)},
		{"Updated:", FieldUpdated.Bytes(e, r)},
		{"Expires:", FieldExpires.Bytes(e, r)},
	}
	for _, row := range rows {
		if _, err := fmt.Fprintf(w, "%-10s", row.label); err != nil {
			return err
		}
		if err := WriteLine(w, row.value); err != nil {
			return err
		}
	}
	return nil
}

// List writes the entries under a NAME KIND USERNAME UPDATED EXPIRES header.
// It deliberately has no password column.
func (Plain) List(out, notice io.Writer, entries []domain.Entry) error {
	if len(entries) == 0 {
		if _, err := fmt.Fprintln(notice, noEntries); err != nil {
			return fmt.Errorf("write notice: %w", err)
		}
		return nil
	}
	var buf bytes.Buffer
	tw := tabwriter.NewWriter(&buf, 0, 0, columnGap, ' ', 0)
	fmt.Fprintln(tw, "NAME\tKIND\tUSERNAME\tUPDATED\tEXPIRES")
	for _, e := range entries {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			e.Name(), e.Kind(), e.Username(), e.UpdatedAt().UTC().Format(dayLayout), e.ExpiresOn())
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	if _, err := io.WriteString(out, trimTrailingSpaces(buf.String())); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	return nil
}

// trimTrailingSpaces drops the padding tabwriter leaves after an empty last
// cell, such as a blank expiry.
func trimTrailingSpaces(table string) string {
	lines := strings.Split(table, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " ")
	}
	return strings.Join(lines, "\n")
}

// WriteLine writes value and a newline in two writes, so a secret is never
// copied into a longer buffer nobody wipes.
func WriteLine(w io.Writer, value []byte) error {
	if _, err := w.Write(value); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}
