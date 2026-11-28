package app

import (
	"context"
	"fmt"

	"save_pwd/internal/domain"
)

// Session is one unlocked vault serving a single command: Open loads and
// decrypts it once, and each mutation saves at most once. A failed Save leaves
// the in-memory vault already changed, so discard the session after any error.
type Session struct {
	store VaultStore
	now   Clock
	// cred is borrowed, not copied: the caller still owns and wipes the
	// master password or vault key it was opened with.
	cred Credential
	// key is the buffer Load or the last Rekey handed out; Wipe zeroes it.
	key   VaultKey
	vault domain.Vault
}

// Open loads the vault once with c: ErrVaultNotFound or ErrUnlock, wrapped
// "load vault: %w".
func (s *Service) Open(ctx context.Context, c Credential) (*Session, error) {
	v, key, err := s.store.Load(ctx, c)
	if err != nil {
		return nil, fmt.Errorf("load vault: %w", err)
	}
	return &Session{store: s.store, now: s.now, cred: saveCredential(c, key), key: key, vault: v}, nil
}

// saveCredential is the credential a session opened with c saves with. A
// session opened with a vault key saves with the buffer Load handed out, the
// one the store keeps using, so Wipe ends the session's saves.
func saveCredential(c Credential, loaded VaultKey) Credential {
	if _, ok := c.Key(); ok {
		return KeyCredential(loaded)
	}
	return c
}

// VaultKey returns the key from Open's Load, or from the last successful
// ChangeMaster. It is the session's own buffer, not a copy.
func (s *Session) VaultKey() VaultKey { return s.key }

// Wipe zeroes the session's vault key; the session cannot save afterwards.
func (s *Session) Wipe() { s.key.Wipe() }

// List returns the entries matching f, sorted by name ignoring case. It never
// touches the store.
func (s *Session) List(f ListFilter) []domain.Entry {
	var matches []domain.Entry
	for _, e := range s.vault.Entries() {
		if f.matches(e) {
			matches = append(matches, e)
		}
	}
	return matches
}

// Rewrite saves the vault unchanged, once, with the session's credential.
func (s *Session) Rewrite(ctx context.Context) error {
	return s.save(ctx)
}

// Find returns the entry named n, ignoring case, or domain.ErrNotFound. It
// never touches the store.
func (s *Session) Find(n domain.Name) (domain.Entry, error) {
	e, err := s.vault.Get(n)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("get entry: %w", err)
	}
	return e, nil
}

// Add builds the entry, stamped now, adds it and saves once. domain.ErrInvalid
// and domain.ErrDuplicate (the name is taken, ignoring case) return without
// saving.
func (s *Session) Add(ctx context.Context, d EntryDraft) (domain.Entry, error) {
	now := s.now.timestamp()
	e, err := domain.NewEntry(domain.EntryFields{
		Name:      d.Name,
		Kind:      d.Kind,
		Username:  d.Username,
		Password:  d.Password,
		URL:       d.URL,
		Notes:     d.Notes,
		CreatedAt: now,
		UpdatedAt: now,
		ExpiresOn: d.ExpiresOn,
	})
	if err != nil {
		return domain.Entry{}, fmt.Errorf("new entry: %w", err)
	}
	if err := s.vault.Add(e); err != nil {
		return domain.Entry{}, fmt.Errorf("add entry: %w", err)
	}
	if err := s.save(ctx); err != nil {
		return domain.Entry{}, err
	}
	return e, nil
}

// Update applies c to the entry named n, ignoring case, and saves once. It
// keeps the creation time and stored display name and stamps the update time.
// ErrNoChanges, domain.ErrNotFound and domain.ErrInvalid return without saving.
func (s *Session) Update(ctx context.Context, n domain.Name, c EntryChanges) (domain.Entry, error) {
	if c.IsEmpty() {
		return domain.Entry{}, ErrNoChanges
	}
	current, err := s.Find(n)
	if err != nil {
		return domain.Entry{}, err
	}
	f := c.applyTo(current.Fields())
	f.UpdatedAt = s.now.timestamp()
	e, err := domain.NewEntry(f)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("update entry: %w", err)
	}
	if err := s.vault.Replace(e); err != nil {
		return domain.Entry{}, fmt.Errorf("replace entry: %w", err)
	}
	if err := s.save(ctx); err != nil {
		return domain.Entry{}, err
	}
	return e, nil
}

// Delete removes the entry named n, ignoring case, and saves once; a missing
// entry is domain.ErrNotFound and nothing is saved.
func (s *Session) Delete(ctx context.Context, n domain.Name) error {
	if err := s.vault.Remove(n); err != nil {
		return fmt.Errorf("remove entry: %w", err)
	}
	return s.save(ctx)
}

// ChangeMaster rekeys the whole vault under next, in one store Rekey that
// draws a new vault key and a fresh salt and nonce and uses the store's
// current KDF parameters. ErrMasterRequired (the session was opened with a
// vault key), then ErrWeakMaster and ErrSameMaster return before anything is
// written. A failed Rekey is wrapped "save vault: %w" (ErrVaultChanged
// included) and leaves the session on the old password and key. On success
// the session uses next and the new key for any later save; next is borrowed
// like the current password, so the caller still wipes both.
func (s *Session) ChangeMaster(ctx context.Context, next MasterPassword) error {
	// Holding a cached vault key must not be enough to lock the owner out.
	current, ok := s.cred.Master()
	if !ok {
		return ErrMasterRequired
	}
	if err := requireMinimum(next); err != nil {
		return err
	}
	// The command exists to rotate a leaked password, so "changing" it to
	// itself would leave the user believing the leak was contained.
	if next.Equal(current) {
		return ErrSameMaster
	}
	key, err := s.store.Rekey(ctx, next, s.vault)
	if err != nil {
		return fmt.Errorf("save vault: %w", err)
	}
	s.cred = MasterCredential(next)
	s.key = key
	return nil
}

func (s *Session) save(ctx context.Context) error {
	if err := s.store.Save(ctx, s.cred, s.vault); err != nil {
		return fmt.Errorf("save vault: %w", err)
	}
	return nil
}
