package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"save_pwd/internal/domain"
)

// VaultStore is the driven port for one vault location.
type VaultStore interface {
	// Create writes a new, empty vault protected by mp under a new random vault
	// key, and never overwrites: ErrVaultExists.
	Create(ctx context.Context, mp MasterPassword) error
	// Load decrypts the vault with c: ErrVaultNotFound or ErrUnlock. It returns
	// the vault key that encrypts this store's later saves; the store keeps
	// using that same buffer, so wiping it (Session.Wipe) ends its saves.
	Load(ctx context.Context, c Credential) (domain.Vault, VaultKey, error)
	// Save atomically replaces the stored vault under the key of the last Load
	// or Rekey. A vault key must be the loaded one, else ErrUnlock. It fails
	// with ErrVaultChanged, writing nothing, when the stored vault differs from
	// the one this store last loaded.
	Save(ctx context.Context, c Credential, v domain.Vault) error
	// Rekey atomically replaces the stored vault under a new random vault key
	// protected by next, re-sealing every entry secret for it, and returns the
	// re-sealed vault and the key; the old key's buffer is wiped. ErrVaultChanged
	// as Save.
	Rekey(ctx context.Context, next MasterPassword, v domain.Vault) (domain.Vault, VaultKey, error)
	// Seal encrypts plain as the given secret of entry id under the vault key
	// of the last Load or Rekey; ErrUnlock when there is none. plain stays the
	// caller's to wipe.
	Seal(id domain.EntryID, field domain.SecretField, plain domain.Secret) (domain.Sealed, error)
	// Open decrypts a secret Seal made for that entry and field, into a new
	// buffer the caller wipes: ErrUnlock for any other key, entry, field or a
	// tampered ciphertext.
	Open(id domain.EntryID, field domain.SecretField, sealed domain.Sealed) (domain.Secret, error)
}

// Clock returns the current time.
type Clock func() time.Time

// EntryDraft is the input for Add; the id and timestamps come from the
// session. Password and Notes (zero for none) are plaintext the caller still
// owns and wipes: the session only seals them.
type EntryDraft struct {
	Name      domain.Name
	Kind      domain.Kind
	Username  string
	Password  domain.Secret
	URL       string
	Notes     domain.Secret
	ExpiresOn domain.Date
}

// EntryChanges is the input for Update. A nil field leaves the entry's value
// unchanged, without opening its secrets; a pointer to "", the zero Date or
// the zero Secret (notes) clears it. Secrets stay the caller's to wipe.
type EntryChanges struct {
	Kind      *domain.Kind
	Username  *string
	Password  *domain.Secret
	URL       *string
	Notes     *domain.Secret
	ExpiresOn *domain.Date
}

// IsEmpty reports whether c requests no change at all.
func (c EntryChanges) IsEmpty() bool {
	return c == EntryChanges{}
}

// applyTo returns f with every requested change made, sealing new secrets
// for f's entry with seal.
func (c EntryChanges) applyTo(f domain.EntryFields, seal func(domain.SecretField, domain.Secret) (domain.Sealed, error)) (domain.EntryFields, error) {
	if c.Kind != nil {
		f.Kind = *c.Kind
	}
	if c.Username != nil {
		f.Username = *c.Username
	}
	if c.Password != nil {
		sealed, err := seal(domain.FieldPassword, *c.Password)
		if err != nil {
			return domain.EntryFields{}, err
		}
		f.Password = sealed
	}
	if c.URL != nil {
		f.URL = *c.URL
	}
	if c.Notes != nil {
		f.Notes = domain.Sealed{}
		if !c.Notes.IsZero() {
			sealed, err := seal(domain.FieldNotes, *c.Notes)
			if err != nil {
				return domain.EntryFields{}, err
			}
			f.Notes = sealed
		}
	}
	if c.ExpiresOn != nil {
		f.ExpiresOn = *c.ExpiresOn
	}
	return f, nil
}

// ListFilter selects the entries List returns; the zero Kind means all kinds.
// Query, when set, keeps entries whose name, username or URL contains it,
// ignoring case. Notes are never searched: they may hold secrets. ExpiresBy,
// when set, keeps entries with an expiry date on or before it, expired ones
// included.
type ListFilter struct {
	Kind      domain.Kind
	Query     string
	ExpiresBy domain.Date
}

// Service runs the vault use cases against one store.
type Service struct {
	store VaultStore
	now   Clock
}

// NewService wires the use cases to their store and clock.
func NewService(store VaultStore, now Clock) *Service {
	return &Service{store: store, now: now}
}

// Init creates an empty vault protected by mp.
func (s *Service) Init(ctx context.Context, mp MasterPassword) error {
	if err := requireMinimum(mp); err != nil {
		return err
	}
	if err := s.store.Create(ctx, mp); err != nil {
		return fmt.Errorf("create vault: %w", err)
	}
	return nil
}

func (f ListFilter) matches(e domain.Entry) bool {
	if f.Kind != "" && e.Kind() != f.Kind {
		return false
	}
	if !f.ExpiresBy.IsZero() && (e.ExpiresOn().IsZero() || f.ExpiresBy.Before(e.ExpiresOn())) {
		return false
	}
	if f.Query == "" {
		return true
	}
	q := domain.Fold(f.Query)
	for _, field := range []string{e.Name().Key(), e.Username(), e.URL()} {
		if strings.Contains(domain.Fold(field), q) {
			return true
		}
	}
	return false
}

// timestamp is the stored form of "now": UTC in whole seconds, so stored and
// printed times agree.
func (c Clock) timestamp() time.Time {
	return c().UTC().Truncate(time.Second)
}
