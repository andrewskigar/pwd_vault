package render

import (
	"encoding/json"
	"fmt"
	"io"

	"nook/internal/app"
	"nook/internal/domain"
)

// entryJSON is get --json's object. Every key is always present, in this
// order, so scripts can rely on the shape; domain types are never encoded.
type entryJSON struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Username string `json:"username"`
	Password string `json:"password"`
	URL      string `json:"url"`
	Notes    string `json:"notes"`
	Created  string `json:"created"`
	Updated  string `json:"updated"`
	Expires  string `json:"expires"`
}

// entrySummaryJSON is a list --json element: never a password, and never
// notes, which --notes-stdin treats as secret.
type entrySummaryJSON struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Username string `json:"username"`
	URL      string `json:"url"`
	Created  string `json:"created"`
	Updated  string `json:"updated"`
	Expires  string `json:"expires"`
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

// EntryJSON writes e as one compact line, with the password masked unless
// showPassword. encoding/json needs strings, so the printed secrets are
// copied into strings here, which cannot be wiped (a residual SECURITY.md
// lists).
func EntryJSON(w io.Writer, e domain.Entry, r Revealed, showPassword bool) error {
	return encodeJSON(w, entryJSON{
		Name:     FieldName.text(e),
		Kind:     FieldKind.text(e),
		Username: FieldUsername.text(e),
		Password: string(r.passwordOrMask(showPassword)),
		URL:      FieldURL.text(e),
		Notes:    string(r.Notes.Bytes()),
		Created:  FieldCreated.text(e),
		Updated:  FieldUpdated.text(e),
		Expires:  FieldExpires.text(e),
	})
}

// EntriesJSON writes entries as one compact array line; no entries is []
// rather than null.
func EntriesJSON(w io.Writer, entries []domain.Entry) error {
	summaries := make([]entrySummaryJSON, 0, len(entries))
	for _, e := range entries {
		summaries = append(summaries, entrySummaryJSON{
			Name:     FieldName.text(e),
			Kind:     FieldKind.text(e),
			Username: FieldUsername.text(e),
			URL:      FieldURL.text(e),
			Created:  FieldCreated.text(e),
			Updated:  FieldUpdated.text(e),
			Expires:  FieldExpires.text(e),
		})
	}
	return encodeJSON(w, summaries)
}

// AuditJSON writes the audit findings as one compact line.
func AuditJSON(w io.Writer, r app.AuditReport) error {
	j := auditJSON{Checked: r.Checked, Reused: [][]string{}, Short: nameStrings(r.Short), Expired: []expiredEntryJSON{}}
	for _, group := range r.Reused {
		j.Reused = append(j.Reused, nameStrings(group))
	}
	for _, e := range r.Expired {
		j.Expired = append(j.Expired, expiredEntryJSON{Name: e.Name().String(), Expires: e.ExpiresOn().String()})
	}
	return encodeJSON(w, j)
}

// encodeJSON writes v and the newline Encode appends. HTML escaping is off
// because the output goes to scripts, not web pages: a name such as a<&>b
// stays readable. The constraint keeps domain types out of the encoder.
func encodeJSON[T entryJSON | []entrySummaryJSON | auditJSON](w io.Writer, v T) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("write json: %w", err)
	}
	return nil
}

// nameStrings is names as text, [] rather than nil when there are none.
func nameStrings(names []domain.Name) []string {
	s := make([]string, len(names))
	for i, n := range names {
		s[i] = n.String()
	}
	return s
}
