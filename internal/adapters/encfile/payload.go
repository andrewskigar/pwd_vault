package encfile

import (
	"encoding/base64"
	"time"

	"save_pwd/internal/domain"
)

// payload is the persistence DTO inside the payload ciphertext. It holds no
// plaintext secret: passwords and notes are sealed blobs (secret.go).
type payload struct {
	Entries []entryDTO `json:"entries"`
}

type entryDTO struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	Username  string    `json:"username"`
	URL       string    `json:"url"`
	Password  string    `json:"password"`        // base64 sealed blob
	Notes     string    `json:"notes,omitempty"` // base64 sealed blob
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	ExpiresOn string    `json:"expires_on,omitempty"`
}

var blobEncoding = base64.StdEncoding

func toPayload(v domain.Vault) payload {
	entries := v.Entries()
	p := payload{Entries: make([]entryDTO, 0, len(entries))}
	for _, e := range entries {
		f := e.Fields()
		dto := entryDTO{
			ID:        f.ID.String(),
			Name:      f.Name.String(),
			Kind:      string(f.Kind),
			Username:  f.Username,
			URL:       f.URL,
			Password:  blobEncoding.EncodeToString(f.Password.Bytes()),
			CreatedAt: f.CreatedAt.UTC(),
			UpdatedAt: f.UpdatedAt.UTC(),
			ExpiresOn: f.ExpiresOn.String(),
		}
		if !f.Notes.IsZero() {
			dto.Notes = blobEncoding.EncodeToString(f.Notes.Bytes())
		}
		p.Entries = append(p.Entries, dto)
	}
	return p
}

// toVault rebuilds the domain vault through its constructors. It reports
// false for any entry the domain rejects, a malformed blob or a repeated id,
// which Load turns into ErrUnlock.
func (p payload) toVault() (domain.Vault, bool) {
	v := domain.NewVault()
	ids := make(map[domain.EntryID]bool, len(p.Entries))
	for _, dto := range p.Entries {
		e, err := dto.toEntry()
		if err != nil || ids[e.ID()] {
			return domain.Vault{}, false
		}
		ids[e.ID()] = true
		if err := v.Add(e); err != nil {
			return domain.Vault{}, false
		}
	}
	return v, true
}

func (dto entryDTO) toEntry() (domain.Entry, error) {
	id, err := domain.ParseEntryID(dto.ID)
	if err != nil {
		return domain.Entry{}, err
	}
	name, err := domain.NewName(dto.Name)
	if err != nil {
		return domain.Entry{}, err
	}
	kind, err := domain.ParseKind(dto.Kind)
	if err != nil {
		return domain.Entry{}, err
	}
	pw, err := decodeBlob(dto.Password)
	if err != nil {
		return domain.Entry{}, err
	}
	var notes domain.Sealed
	if dto.Notes != "" {
		if notes, err = decodeBlob(dto.Notes); err != nil {
			return domain.Entry{}, err
		}
	}
	expires, err := domain.ParseDate(dto.ExpiresOn)
	if err != nil {
		return domain.Entry{}, err
	}
	return domain.NewEntry(domain.EntryFields{
		ID:        id,
		Name:      name,
		Kind:      kind,
		Username:  dto.Username,
		URL:       dto.URL,
		Password:  pw,
		Notes:     notes,
		CreatedAt: dto.CreatedAt.UTC(),
		UpdatedAt: dto.UpdatedAt.UTC(),
		ExpiresOn: expires,
	})
}

// decodeBlob reads a base64 sealed blob, which must be long enough to hold a
// nonce and a tag.
func decodeBlob(s string) (domain.Sealed, error) {
	b, err := blobEncoding.DecodeString(s)
	if err != nil || len(b) < minSecretSize {
		return domain.Sealed{}, domain.ErrInvalid
	}
	return domain.NewSealed(b), nil
}
