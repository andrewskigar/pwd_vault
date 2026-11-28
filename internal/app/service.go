package app

import (
	"context"
	"fmt"
	"time"

	"save_pwd/internal/domain"
)

// VaultStore is the driven port for one vault location.
type VaultStore interface {
	// Create writes a new vault protected by mp and never overwrites:
	// ErrVaultExists.
	Create(ctx context.Context, mp MasterPassword, v domain.Vault) error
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
	// protected by next and returns that key; the old key's buffer is wiped.
	// ErrVaultChanged as Save.
	Rekey(ctx context.Context, next MasterPassword, v domain.Vault) (VaultKey, error)
}

// Clock returns the current time.
type Clock func() time.Time

// EntryDraft is the input for Add; the timestamps come from the Clock.
type EntryDraft struct {
	Name      domain.Name
	Kind      domain.Kind
	Username  string
	Password  domain.Password
	URL       string
	Notes     string
	ExpiresOn domain.Date
}

// EntryChanges is the input for Update. A nil field leaves the entry's value
// unchanged; a pointer to "" or to the zero Date clears it.
type EntryChanges struct {
	Kind      *domain.Kind
	Username  *string
	Password  *domain.Password
	URL       *string
	Notes     *string
	ExpiresOn *domain.Date
}

// IsEmpty reports whether c requests no change at all.
func (c EntryChanges) IsEmpty() bool {
	return c == EntryChanges{}
}

// applyTo returns f with every requested change made.
func (c EntryChanges) applyTo(f domain.EntryFields) domain.EntryFields {
	if c.Kind != nil {
		f.Kind = *c.Kind
	}
	if c.Username != nil {
		f.Username = *c.Username
	}
	if c.Password != nil {
		f.Password = *c.Password
	}
	if c.URL != nil {
		f.URL = *c.URL
	}
	if c.Notes != nil {
		f.Notes = *c.Notes
	}
	if c.ExpiresOn != nil {
		f.ExpiresOn = *c.ExpiresOn
	}
	return f
}

// ListFilter selects the entries List returns; the zero Kind means all kinds.
type ListFilter struct {
	Kind domain.Kind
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
	if err := s.store.Create(ctx, mp, domain.NewVault()); err != nil {
		return fmt.Errorf("create vault: %w", err)
	}
	return nil
}

// The one-shot methods below (Add, Get, List, Update, Delete, ChangeMaster)
// wipe the session's vault key before they return, so no key outlives the
// call.

// Add stores a new entry created now, or returns domain.ErrDuplicate when the
// name is taken (ignoring case). It is Open followed by Session.Add, so the
// vault is loaded before the draft is validated.
func (s *Service) Add(ctx context.Context, c Credential, d EntryDraft) (domain.Entry, error) {
	sess, err := s.Open(ctx, c)
	if err != nil {
		return domain.Entry{}, err
	}
	defer sess.Wipe()
	return sess.Add(ctx, d)
}

// Get returns the entry named n, ignoring case, or domain.ErrNotFound.
func (s *Service) Get(ctx context.Context, c Credential, n domain.Name) (domain.Entry, error) {
	sess, err := s.Open(ctx, c)
	if err != nil {
		return domain.Entry{}, err
	}
	defer sess.Wipe()
	return sess.Find(n)
}

// List returns the entries matching f, sorted by name ignoring case. It only
// reads the vault, so it never saves.
func (s *Service) List(ctx context.Context, c Credential, f ListFilter) ([]domain.Entry, error) {
	sess, err := s.Open(ctx, c)
	if err != nil {
		return nil, err
	}
	defer sess.Wipe()
	return sess.List(f), nil
}

// Update applies c to the entry named n, ignoring case, and saves only when the
// changed entry is valid: ErrNoChanges, domain.ErrNotFound, domain.ErrInvalid.
// It is Open followed by Session.Update, so the vault is loaded before the
// changes are checked.
func (s *Service) Update(ctx context.Context, c Credential, n domain.Name, changes EntryChanges) (domain.Entry, error) {
	sess, err := s.Open(ctx, c)
	if err != nil {
		return domain.Entry{}, err
	}
	defer sess.Wipe()
	return sess.Update(ctx, n, changes)
}

// Delete removes the entry named n, ignoring case, and saves; a missing entry
// is domain.ErrNotFound and nothing is saved.
func (s *Service) Delete(ctx context.Context, c Credential, n domain.Name) error {
	sess, err := s.Open(ctx, c)
	if err != nil {
		return err
	}
	defer sess.Wipe()
	return sess.Delete(ctx, n)
}

// ChangeMaster rekeys the whole vault under next instead of current: ErrUnlock,
// ErrWeakMaster or ErrSameMaster write nothing. It is Open with current
// followed by Session.ChangeMaster.
func (s *Service) ChangeMaster(ctx context.Context, current, next MasterPassword) error {
	sess, err := s.Open(ctx, MasterCredential(current))
	if err != nil {
		return err
	}
	defer sess.Wipe()
	return sess.ChangeMaster(ctx, next)
}

func (f ListFilter) matches(e domain.Entry) bool {
	return f.Kind == "" || e.Kind() == f.Kind
}

// timestamp is the stored form of "now": UTC in whole seconds, so stored and
// printed times agree.
func (c Clock) timestamp() time.Time {
	return c().UTC().Truncate(time.Second)
}
