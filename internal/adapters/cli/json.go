package cli

import (
	"encoding/json"
	"fmt"
	"io"

	"save_pwd/internal/domain"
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

// writeEntryJSON prints e as one compact line, with the password as the block
// would show it: the mask unless --show. encoding/json needs strings, so the
// printed secrets are copied into strings here, which cannot be wiped (a
// residual SECURITY.md lists).
func writeEntryJSON(w io.Writer, e domain.Entry, r revealed, show bool) error {
	return encodeJSON(w, entryJSON{
		Name:     fieldName.value(e),
		Kind:     fieldKind.value(e),
		Username: fieldUsername.value(e),
		Password: string(passwordBytes(r, show)),
		URL:      fieldURL.value(e),
		Notes:    string(r.notes.Bytes()),
		Created:  fieldCreated.value(e),
		Updated:  fieldUpdated.value(e),
		Expires:  fieldExpires.value(e),
	})
}

// writeEntriesJSON prints entries as one compact array line; no entries is
// [] rather than null.
func writeEntriesJSON(w io.Writer, entries []domain.Entry) error {
	summaries := make([]entrySummaryJSON, 0, len(entries))
	for _, e := range entries {
		summaries = append(summaries, entrySummaryJSON{
			Name:     fieldName.value(e),
			Kind:     fieldKind.value(e),
			Username: fieldUsername.value(e),
			URL:      fieldURL.value(e),
			Created:  fieldCreated.value(e),
			Updated:  fieldUpdated.value(e),
			Expires:  fieldExpires.value(e),
		})
	}
	return encodeJSON(w, summaries)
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
