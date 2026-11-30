package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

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
	e, err := s.newEntry(d)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("new entry: %w", err)
	}
	err = s.commit(ctx, []domain.Name{d.Name}, func(v *domain.Vault) error {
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
	f, err := c.applyTo(current.Fields(), func(field domain.SecretField, plain domain.Secret) (domain.Sealed, error) {
		return s.seal(current.ID(), field, plain)
	})
	if err != nil {
		return domain.Entry{}, err
	}
	f.UpdatedAt = s.now.timestamp()
	e, err := domain.NewEntry(f)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("update entry: %w", err)
	}
	err = s.commit(ctx, []domain.Name{n}, func(v *domain.Vault) error {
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
	return s.commit(ctx, []domain.Name{n}, func(v *domain.Vault) error {
		if err := v.Remove(n); err != nil {
			return fmt.Errorf("remove entry: %w", err)
		}
		return nil
	})
}

// Rename gives the entry named from, ignoring case, the name to, keeping
// every other field and its creation time and stamping the update time, and
// saves. A change of case alone is a rename. ErrNoChanges (to is exactly the
// stored name), domain.ErrNotFound and domain.ErrDuplicate (to names another
// entry) return without saving. A concurrent commit is replayed only while
// both names are untouched.
func (s *Session) Rename(ctx context.Context, from, to domain.Name) (domain.Entry, error) {
	current, err := s.Find(from)
	if err != nil {
		return domain.Entry{}, err
	}
	if current.Name() == to {
		return domain.Entry{}, ErrNoChanges
	}
	f := current.Fields()
	f.Name = to
	f.UpdatedAt = s.now.timestamp()
	e, err := domain.NewEntry(f)
	if err != nil {
		return domain.Entry{}, fmt.Errorf("rename entry: %w", err)
	}
	err = s.commit(ctx, []domain.Name{from, to}, func(v *domain.Vault) error {
		if err := v.Rename(from, e); err != nil {
			return fmt.Errorf("rename entry: %w", err)
		}
		return nil
	})
	if err != nil {
		return domain.Entry{}, err
	}
	return e, nil
}

// maxSaveAttempts bounds how often commit replays a mutation onto a vault
// that other writers keep changing.
const maxSaveAttempts = 3

// commit applies mutate to the session's vault and saves it. When another
// writer committed since the session loaded (ErrVaultChanged), it reloads the
// vault with the session's credential and, if every entry named in
// targets is exactly as the session first saw it (present with the same data,
// or absent), replays mutate onto the new vault and saves again, up to maxSaveAttempts
// saves. Edits to other entries are thus kept, never overwritten. If a target
// changed, or the vault can no longer be reloaded, the result is
// ErrVaultChanged and the stored vault keeps the other writer's version.
func (s *Session) commit(ctx context.Context, targets []domain.Name, mutate func(v *domain.Vault) error) error {
	before := s.snapshot(targets)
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
		if !s.unchanged(targets, before) {
			return err
		}
	}
}

// found is one target as the session saw it: absent, or present with e.
type found struct {
	e  domain.Entry
	ok bool
}

// snapshot records each target as the session's vault holds it now.
func (s *Session) snapshot(targets []domain.Name) []found {
	snap := make([]found, len(targets))
	for i, n := range targets {
		snap[i].e, snap[i].ok = s.lookup(n)
	}
	return snap
}

// unchanged reports whether every target is as before recorded it.
func (s *Session) unchanged(targets []domain.Name, before []found) bool {
	for i, n := range targets {
		e, ok := s.lookup(n)
		if ok != before[i].ok || (ok && !e.Equal(before[i].e)) {
			return false
		}
	}
	return true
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
	v, key, err := s.store.Rekey(ctx, next, s.vault)
	if err != nil {
		return fmt.Errorf("save vault: %w", err)
	}
	s.cred = MasterCredential(next)
	s.key = key
	s.vault = v
	return nil
}

func (s *Session) save(ctx context.Context) error {
	if err := s.store.Save(ctx, s.cred, s.vault); err != nil {
		return fmt.Errorf("save vault: %w", err)
	}
	return nil
}

// Similar returns up to limit entry names that n may have been meant as:
// names containing n, contained in it, or within a small edit distance (one
// edit for names of up to four characters, two otherwise), all ignoring
// case. Closer names come first, then by name. It never touches the store.
func (s *Session) Similar(n domain.Name, limit int) []domain.Name {
	query := []rune(n.Key())
	maxEdits := 2
	if len(query) <= 4 {
		maxEdits = 1
	}
	type candidate struct {
		name  domain.Name
		score int
	}
	var found []candidate
	for _, e := range s.vault.Entries() {
		key := e.Name().Key()
		score := editDistance(query, []rune(key))
		switch {
		case score == 0:
			continue // the name itself: Find would have found it
		case strings.Contains(key, string(query)) || strings.Contains(string(query), key):
			score = 0
		case score > maxEdits:
			continue
		}
		found = append(found, candidate{e.Name(), score})
	}
	slices.SortStableFunc(found, func(a, b candidate) int { return a.score - b.score })
	out := make([]domain.Name, 0, min(limit, len(found)))
	for _, c := range found[:min(limit, len(found))] {
		out = append(out, c.name)
	}
	return out
}

// editDistance is the Levenshtein distance between a and b, in runes.
func editDistance(a, b []rune) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

// newEntry builds the entry d describes: a new id, d's secrets sealed for it
// and the session's now as both times. d's secrets stay the caller's.
func (s *Session) newEntry(d EntryDraft) (domain.Entry, error) {
	id := domain.NewEntryID()
	pw, err := s.seal(id, domain.FieldPassword, d.Password)
	if err != nil {
		return domain.Entry{}, err
	}
	var notes domain.Sealed
	if !d.Notes.IsZero() {
		if notes, err = s.seal(id, domain.FieldNotes, d.Notes); err != nil {
			return domain.Entry{}, err
		}
	}
	now := s.now.timestamp()
	return domain.NewEntry(domain.EntryFields{
		ID: id, Name: d.Name, Kind: d.Kind, Username: d.Username, URL: d.URL,
		Password: pw, Notes: notes, CreatedAt: now, UpdatedAt: now, ExpiresOn: d.ExpiresOn,
	})
}

// seal seals plain for entry id. An empty password is domain.ErrInvalid here,
// before the store sees it.
func (s *Session) seal(id domain.EntryID, field domain.SecretField, plain domain.Secret) (domain.Sealed, error) {
	if field == domain.FieldPassword && plain.IsZero() {
		return domain.Sealed{}, fmt.Errorf("password is required: %w", domain.ErrInvalid)
	}
	sealed, err := s.store.Seal(id, field, plain)
	if err != nil {
		return domain.Sealed{}, fmt.Errorf("seal %s: %w", field, err)
	}
	return sealed, nil
}

// Reveal opens e's secret field into a buffer the caller wipes; an entry
// without notes reveals the zero Secret. Only what a command prints or copies
// is ever revealed.
func (s *Session) Reveal(e domain.Entry, field domain.SecretField) (domain.Secret, error) {
	sealed := e.Sealed(field)
	if field == domain.FieldNotes && sealed.IsZero() {
		return domain.Secret{}, nil
	}
	plain, err := s.store.Open(e.ID(), field, sealed)
	if err != nil {
		return domain.Secret{}, fmt.Errorf("open %s: %w", field, err)
	}
	return plain, nil
}
