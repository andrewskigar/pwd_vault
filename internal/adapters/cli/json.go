package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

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

// writeEntryJSON prints e as one compact line. password is what the block
// would show: the mask unless --show.
func writeEntryJSON(w io.Writer, e domain.Entry, password string) error {
	return encodeJSON(w, entryJSON{
		Name:     e.Name().String(),
		Kind:     string(e.Kind()),
		Username: e.Username(),
		Password: password,
		URL:      e.URL(),
		Notes:    e.Notes(),
		Created:  e.CreatedAt().UTC().Format(time.RFC3339),
		Updated:  e.UpdatedAt().UTC().Format(time.RFC3339),
		Expires:  e.ExpiresOn().String(),
	})
}

// writeEntriesJSON prints entries as one compact array line; no entries is
// [] rather than null.
func writeEntriesJSON(w io.Writer, entries []domain.Entry) error {
	summaries := make([]entrySummaryJSON, 0, len(entries))
	for _, e := range entries {
		summaries = append(summaries, entrySummaryJSON{
			Name:     e.Name().String(),
			Kind:     string(e.Kind()),
			Username: e.Username(),
			URL:      e.URL(),
			Created:  e.CreatedAt().UTC().Format(time.RFC3339),
			Updated:  e.UpdatedAt().UTC().Format(time.RFC3339),
			Expires:  e.ExpiresOn().String(),
		})
	}
	return encodeJSON(w, summaries)
}

// encodeJSON writes v and the newline Encode appends. HTML escaping is off
// because the output goes to scripts, not web pages: a name such as a<&>b
// stays readable. The constraint keeps domain types out of the encoder.
func encodeJSON[T entryJSON | []entrySummaryJSON](w io.Writer, v T) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("write json: %w", err)
	}
	return nil
}
