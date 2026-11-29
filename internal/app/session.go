package app

import (
	"context"
	"errors"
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
	// owned is a master password the session asked for itself (Unlock), not
	// borrowed from the caller; Wipe zeroes it too.
	owned MasterPassword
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

// Wipe zeroes the session's vault key, and the master password if Unlock
// asked for it; the session cannot save afterwards.
func (s *Session) Wipe() {
	s.key.Wipe()
	s.owned.Wipe()
}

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
	err = s.commit(ctx, d.Name, func(v *domain.Vault) error {
		if err := v.Add(e); err != nil {
			return fmt.Errorf("add entry: %w", err)
		}
		return nil
	})
	if err != nil {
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
	err = s.commit(ctx, n, func(v *domain.Vault) error {
		if err := v.Replace(e); err != nil {
			return fmt.Errorf("replace entry: %w", err)
		}
		return nil
	})
	if err != nil {
		return domain.Entry{}, err
	}
	return e, nil
}

// Delete removes the entry named n, ignoring case, and saves; a missing
// entry is domain.ErrNotFound and nothing is saved.
func (s *Session) Delete(ctx context.Context, n domain.Name) error {
	return s.commit(ctx, n, func(v *domain.Vault) error {
		if err := v.Remove(n); err != nil {
			return fmt.Errorf("remove entry: %w", err)
		}
		return nil
	})
}

// maxSaveAttempts bounds how often commit replays a mutation onto a vault
// that other writers keep changing.
const maxSaveAttempts = 3

// commit applies mutate to the session's vault and saves it. When another
// writer committed since the session loaded (ErrVaultChanged), it reloads the
// vault with the session's credential and, if the entry named target is
// exactly as the session first saw it (present with the same data, or absent),
// replays mutate onto the new vault and saves again, up to maxSaveAttempts
// saves. Edits to other entries are thus kept, never overwritten. If target
// changed, or the vault can no longer be reloaded, the result is
// ErrVaultChanged and the stored vault keeps the other writer's version.
func (s *Session) commit(ctx context.Context, target domain.Name, mutate func(v *domain.Vault) error) error {
	before, had := s.lookup(target)
	for attempt := 1; ; attempt++ {
		if err := mutate(&s.vault); err != nil {
			return err
		}
		err := s.save(ctx)
		if !errors.Is(err, ErrVaultChanged) || attempt == maxSaveAttempts {
			return err
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if s.reload(ctx) != nil {
			return err
		}
		after, has := s.lookup(target)
		if has != had || (had && !after.Equal(before)) {
			return err
		}
	}
}

// lookup returns the entry named n and whether the session's vault holds it.
func (s *Session) lookup(n domain.Name) (domain.Entry, bool) {
	e, err := s.vault.Get(n)
	return e, err == nil
}

// reload replaces the session's vault and key with a fresh Load. The store
// wipes the key buffer the session held, so the session moves to the new
// one, which Wipe then clears.
func (s *Session) reload(ctx context.Context) error {
	v, key, err := s.store.Load(ctx, s.cred)
	if err != nil {
		return err
	}
	s.vault = v
	s.cred = saveCredential(s.cred, key)
	s.key = key
	return nil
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
