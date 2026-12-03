// Package encfile stores the vault in one file encrypted under a random vault
// key, which a key derived from the master password wraps (Argon2id +
// XChaCha20-Poly1305).
package encfile

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// Params is the Argon2id cost used when writing a vault.
type Params struct {
	Time      uint32
	MemoryKiB uint32
	Threads   uint8
}

// DefaultParams is the production Argon2id cost.
func DefaultParams() Params { return Params{Time: 3, MemoryKiB: 64 * 1024, Threads: 4} }

// Store is the encrypted vault file at one path. It satisfies app.VaultStore.
type Store struct {
	path   string
	params Params
	// rename replaces the vault with the finished temp file and makes that
	// durable (replaceFile); tests swap it to inject a failure at the last
	// step of a save.
	rename func(oldpath, newpath string) error
	// derive runs Argon2id; tests swap it to observe which header params
	// reach the KDF, which a wall-clock budget could only infer.
	derive func(mp app.MasterPassword, h header) []byte
	// resolve follows symlinks in the vault path; tests swap it to stand in
	// for a link where creating one needs privileges.
	resolve func(path string) (string, error)
	// version is the SHA-256 of the file bytes this store last loaded or wrote,
	// nil until then. It is a change detector, not a secret: every save uses a
	// fresh payload nonce, so any other writer's commit changes the bytes.
	version *[sha256.Size]byte
	// exposed records whether other accounts could read the vault file when
	// this store last loaded it successfully.
	exposed bool
	// key is the vault key the last Load or Rekey handed out, which the store
	// keeps and encrypts every save under; nil until then. Wiping the handed
	// out buffer wipes this one, which ends the store's saves.
	key []byte
	// calibrateTo, when not zero, makes Create calibrate the params (Calibrate);
	// measure times one derivation (measureKDF; tests swap it) and summary
	// describes what Create chose.
	calibrateTo time.Duration
	measure     func(Params) time.Duration
	summary     string
	// envelope is the header of the last file this store loaded or saved,
	// whose params, salt and wrapped key a key save keeps byte for byte; nil
	// until then.
	envelope *header
}

// New returns a store for path that encrypts with p.
func New(path string, p Params) *Store {
	return &Store{path: path, params: p, rename: replaceFile, derive: deriveKey, resolve: filepath.EvalSymlinks, measure: measureKDF}
}

// Create reserves the path with O_EXCL, so an existing vault is never
// overwritten even by a concurrent init, then writes an empty vault atomically
// under a new random vault key wrapped by mp. The store does not keep that
// key: it is wiped after the write.
func (s *Store) Create(ctx context.Context, mp app.MasterPassword) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.makeDir(); err != nil {
		return err
	}
	if s.calibrateTo > 0 {
		base := s.params
		d := s.measure(base)
		s.params = calibrate(base, s.calibrateTo, func(Params) time.Duration { return d })
		if d > 0 {
			s.summary = describeParams(s.params, estimate(base, s.params, d))
		}
	}
	reserved, err := os.OpenFile(s.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return app.ErrVaultExists
	}
	if err != nil {
		return fmt.Errorf("create vault file: %w", err)
	}
	if err := reserved.Close(); err != nil {
		return s.abandon(fmt.Errorf("create vault file: %w", err))
	}
	if err := restrictFile(s.path); err != nil {
		return s.abandon(err)
	}
	key, err := newVaultKey()
	if err != nil {
		return s.abandon(err)
	}
	defer clear(key)
	data, _, err := s.seal(mp, key, toPayload(domain.NewVault()))
	if err != nil {
		return s.abandon(err)
	}
	if err := s.writeAtomic(ctx, data); err != nil {
		return s.abandon(err)
	}
	return nil
}

// makeDir creates the vault's directory if needed. Only a directory created
// here is restricted to the owner: an existing one (e.g. Documents) belongs
// to the user and keeps its permissions, and intermediate levels made by
// MkdirAll keep their defaults.
func (s *Store) makeDir() error {
	dir := filepath.Dir(s.path)
	_, statErr := os.Stat(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create vault directory: %w", err)
	}
	if !errors.Is(statErr, fs.ErrNotExist) {
		return nil
	}
	return restrictDir(dir)
}

// Save encrypts v under the vault key of the last Load or Rekey, with a fresh
// payload nonce, and atomically replaces the vault file:
//   - with a master password it re-wraps that key under a fresh salt and wrap
//     nonce and the store's params, drawing a new key when the store never
//     loaded;
//   - with a vault key, which must be the loaded key, it keeps the stored
//     envelope byte for byte and runs no KDF.
//
// Any other credential, or a key this store wiped, is app.ErrUnlock with
// nothing written. After a Load it fails with app.ErrVaultChanged, writing
// nothing, when the file no longer holds the bytes this store last loaded or
// wrote; a store that never loaded skips that check.
func (s *Store) Save(ctx context.Context, c app.Credential, v domain.Vault) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if k, ok := c.Key(); ok {
		return s.saveUnderKey(ctx, k, v)
	}
	mp, ok := c.Master()
	if !ok {
		return app.ErrUnlock
	}
	return s.saveUnderMaster(ctx, mp, v)
}

func (s *Store) saveUnderKey(ctx context.Context, k app.VaultKey, v domain.Vault) error {
	if s.envelope == nil || !s.holds(k.Bytes()) {
		return app.ErrUnlock
	}
	data, err := sealPayload(*s.envelope, s.key, toPayload(v))
	if err != nil {
		return err
	}
	return s.writeAtomic(ctx, data)
}

func (s *Store) saveUnderMaster(ctx context.Context, mp app.MasterPassword, v domain.Vault) error {
	if s.key == nil {
		// A store that never loaded has no key to keep, so its first save
		// draws the one later saves keep.
		fresh, err := newVaultKey()
		if err != nil {
			return err
		}
		s.key = fresh
	}
	if isWiped(s.key) {
		return app.ErrUnlock
	}
	return s.writeWrapped(ctx, mp, s.key, v)
}

// holds reports, in constant time, whether k is the vault key this store
// keeps. A wiped key is no key.
func (s *Store) holds(k []byte) bool {
	return !isWiped(s.key) && subtle.ConstantTimeCompare(s.key, k) == 1
}

// isWiped reports whether key is empty or all zero. Sealing under such a key
// would write a vault its real key no longer opens.
func isWiped(key []byte) bool {
	return subtle.ConstantTimeCompare(key, make([]byte, len(key))) == 1
}

// writeWrapped writes v under key wrapped by mp and, once the file is
// replaced, keeps the new envelope for later key saves.
func (s *Store) writeWrapped(ctx context.Context, mp app.MasterPassword, key []byte, v domain.Vault) error {
	data, envelope, err := s.seal(mp, key, toPayload(v))
	if err != nil {
		return err
	}
	if err := s.writeAtomic(ctx, data); err != nil {
		return err
	}
	s.envelope = &envelope
	return nil
}

// Rekey writes v under a new random vault key wrapped by next, with a fresh
// salt, wrap nonce and payload nonce and the store's params, every entry
// secret re-sealed for the new key (each plaintext wiped as soon as it is
// re-sealed), then keeps and returns that key and the re-sealed vault; the old
// key's buffer is wiped. A failed Rekey, app.ErrVaultChanged included, keeps
// the old key and writes nothing. Without a loaded key it is app.ErrUnlock.
func (s *Store) Rekey(ctx context.Context, next app.MasterPassword, v domain.Vault) (domain.Vault, app.VaultKey, error) {
	if err := ctx.Err(); err != nil {
		return domain.Vault{}, app.VaultKey{}, err
	}
	if isWiped(s.key) {
		return domain.Vault{}, app.VaultKey{}, app.ErrUnlock
	}
	// Drawn before the write, so a failure here leaves the file untouched.
	fresh, err := newVaultKey()
	if err != nil {
		return domain.Vault{}, app.VaultKey{}, err
	}
	resealed, err := s.reseal(v, fresh)
	if err != nil {
		clear(fresh)
		return domain.Vault{}, app.VaultKey{}, err
	}
	if err := s.writeWrapped(ctx, next, fresh, resealed); err != nil {
		clear(fresh)
		return domain.Vault{}, app.VaultKey{}, err
	}
	key, err := s.retain(fresh)
	if err != nil {
		return domain.Vault{}, app.VaultKey{}, err
	}
	return resealed, key, nil
}

// reseal returns v with every secret opened under the store's key and sealed
// again under next.
func (s *Store) reseal(v domain.Vault, next []byte) (domain.Vault, error) {
	out := domain.NewVault()
	for _, e := range v.Entries() {
		f := e.Fields()
		var err error
		if f.Password, err = s.resealOne(f.ID, domain.FieldPassword, f.Password, next); err != nil {
			return domain.Vault{}, err
		}
		if !f.Notes.IsZero() {
			if f.Notes, err = s.resealOne(f.ID, domain.FieldNotes, f.Notes, next); err != nil {
				return domain.Vault{}, err
			}
		}
		resealed, err := domain.NewEntry(f)
		if err != nil {
			return domain.Vault{}, err
		}
		if err := out.Add(resealed); err != nil {
			return domain.Vault{}, err
		}
	}
	return out, nil
}

func (s *Store) resealOne(id domain.EntryID, field domain.SecretField, sealed domain.Sealed, next []byte) (domain.Sealed, error) {
	plain, ok := openSecret(s.key, id, field, sealed.Bytes())
	if !ok {
		return domain.Sealed{}, app.ErrUnlock
	}
	defer clear(plain)
	blob, err := sealSecret(next, id, field, plain)
	if err != nil {
		return domain.Sealed{}, err
	}
	return domain.NewSealed(blob), nil
}

// Seal seals plain as the field secret of entry id under the vault key of the
// last Load or Rekey: app.ErrUnlock when there is none or it was wiped.
func (s *Store) Seal(id domain.EntryID, field domain.SecretField, plain domain.Secret) (domain.Sealed, error) {
	if isWiped(s.key) {
		return domain.Sealed{}, app.ErrUnlock
	}
	blob, err := sealSecret(s.key, id, field, plain.Bytes())
	if err != nil {
		return domain.Sealed{}, err
	}
	return domain.NewSealed(blob), nil
}

// Open opens a secret Seal made, into a new buffer the caller wipes:
// app.ErrUnlock for no key, another entry or field, or a tampered blob.
func (s *Store) Open(id domain.EntryID, field domain.SecretField, sealed domain.Sealed) (domain.Secret, error) {
	if isWiped(s.key) {
		return domain.Secret{}, app.ErrUnlock
	}
	plain, ok := openSecret(s.key, id, field, sealed.Bytes())
	if !ok {
		return domain.Secret{}, app.ErrUnlock
	}
	var (
		secret domain.Secret
		err    error
	)
	if field == domain.FieldNotes {
		secret, err = domain.NewNotes(plain)
	} else {
		secret, err = domain.NewPassword(plain)
	}
	if err != nil {
		// Only the vault key's holder can seal; a valid seal of invalid
		// text is a damaged vault like any other.
		return domain.Secret{}, app.ErrUnlock
	}
	return secret, nil
}

// newVaultKey draws a random vault key.
func newVaultKey() ([]byte, error) {
	b := make([]byte, app.VaultKeySize)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("generate vault key: %w", err)
	}
	return b, nil
}

// retain makes b the vault key this store keeps and hands out, wiping the one
// before.
func (s *Store) retain(b []byte) (app.VaultKey, error) {
	clear(s.key)
	s.key = b
	return app.NewVaultKey(b)
}

// abandon removes the file Create reserved and returns cause.
func (s *Store) abandon(cause error) error {
	if err := os.Remove(s.path); err != nil {
		return errors.Join(cause, fmt.Errorf("remove incomplete vault: %w", err))
	}
	return cause
}

// Load decrypts the vault with c. Every problem with the file's content yields
// the same app.ErrUnlock, so a wrong password, a wrong key and tampering look
// alike. A vault key runs no KDF. On success it keeps and returns the file's
// vault key, which later saves encrypt under.
func (s *Store) Load(ctx context.Context, c app.Credential) (domain.Vault, app.VaultKey, error) {
	s.exposed = false
	if err := ctx.Err(); err != nil {
		return domain.Vault{}, app.VaultKey{}, err
	}
	raw, err := readLimited(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return domain.Vault{}, app.VaultKey{}, app.ErrVaultNotFound
	}
	if err != nil {
		return domain.Vault{}, app.VaultKey{}, err
	}
	if err := keyFileMismatch(c, raw); err != nil {
		return domain.Vault{}, app.VaultKey{}, err
	}
	o, ok := s.open(c, raw)
	if !ok {
		return domain.Vault{}, app.VaultKey{}, app.ErrUnlock
	}
	v, ok := decodeVault(o.plain)
	if !ok {
		clear(o.key)
		return domain.Vault{}, app.VaultKey{}, app.ErrUnlock
	}
	key, err := s.retain(o.key)
	if err != nil {
		return domain.Vault{}, app.VaultKey{}, err
	}
	s.envelope = o.envelope
	// Hashing the bytes just decrypted, not a second read, leaves no window
	// in which the version and the loaded vault could disagree.
	sum := sha256.Sum256(raw)
	s.version = &sum
	// Judged only after the unlock succeeded, so a wrong password learns
	// nothing about the file's permissions.
	s.exposed = s.targetExposed()
	return v, key, nil
}

// opened is a decrypted file: its plaintext, its vault key in a store-owned
// buffer, and its envelope.
type opened struct {
	plain    []byte
	key      []byte
	envelope *header
}

// decodeVault rebuilds the vault from plain, which it wipes, reporting false
// for any problem.
func decodeVault(plain []byte) (domain.Vault, bool) {
	defer clear(plain)
	var p payload
	if err := json.Unmarshal(plain, &p); err != nil {
		return domain.Vault{}, false
	}
	return p.toVault()
}

// Exposed reports whether the vault file this store last loaded successfully
// could be read by other accounts when it was loaded. It is false before a
// successful Load, after a failed one, and whenever the check could not be made.
func (s *Store) Exposed() bool { return s.exposed }

// targetExposed judges the file a symlinked vault path points to, since the
// link's own permissions say nothing about who can read the vault. It costs a
// stat or a volume and ACL query, and never runs the KDF.
func (s *Store) targetExposed() bool {
	target, err := s.target()
	if err != nil {
		return false
	}
	return exposedToOthers(target)
}

// readLimited checks the size before reading, so an oversize file is
// rejected without being loaded into memory.
func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat vault: %w", err)
	}
	if info.Size() > maxFileSize {
		return nil, app.ErrUnlock
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("read vault: %w", err)
	}
	return raw, nil
}

// open decrypts raw with c, reporting false for any problem. Headers this
// version cannot open, and out-of-bounds params, fail before the KDF runs.
func (s *Store) open(c app.Credential, raw []byte) (opened, bool) {
	if len(raw) > maxFileSize {
		return opened{}, false
	}
	if len(raw) < minFileSize {
		return opened{}, false
	}
	h, ok := decodeHeader(raw)
	if !ok {
		return opened{}, false
	}
	key, ok := s.vaultKey(c, h, raw)
	if !ok {
		return opened{}, false
	}
	plain, ok := openSealed(key, h.payloadNonce, raw[headerSize:], raw[:headerSize])
	if !ok {
		clear(key)
		return opened{}, false
	}
	return opened{plain: plain, key: key, envelope: &h}, true
}

// vaultKey returns a store-owned copy of the vault key: c's own, which costs
// no KDF run, or the one the master password unwraps from h.
func (s *Store) vaultKey(c app.Credential, h header, raw []byte) ([]byte, bool) {
	if k, ok := c.Key(); ok {
		if len(k.Bytes()) != app.VaultKeySize {
			return nil, false
		}
		return bytes.Clone(k.Bytes()), true
	}
	mp, ok := c.Master()
	if !ok {
		return nil, false
	}
	wrapping := s.derive(mp, h)
	defer clear(wrapping)
	return openSealed(wrapping, h.nonce, h.wrappedKey[:], raw[:offWrappedKey])
}

func openSealed(key []byte, nonce [nonceSize]byte, sealed, additional []byte) ([]byte, bool) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, false
	}
	plain, err := aead.Open(nil, nonce[:], sealed, additional)
	if err != nil {
		return nil, false
	}
	return plain, true
}

// seal encrypts p under key behind a new envelope that wraps key
// under mp with the store's params and a fresh salt and wrap nonce. It
// returns the whole file and that envelope.
func (s *Store) seal(mp app.MasterPassword, key []byte, p payload) ([]byte, header, error) {
	envelope, err := s.wrap(mp, key)
	if err != nil {
		return nil, header{}, err
	}
	data, err := sealPayload(envelope, key, p)
	if err != nil {
		return nil, header{}, err
	}
	return data, envelope, nil
}

// wrap seals key under the key mp derives with the store's params over a
// fresh salt, with a fresh wrap nonce; bytes [0,62) are authenticated.
func (s *Store) wrap(mp app.MasterPassword, key []byte) (header, error) {
	h := header{params: s.wrapParams(), keyFile: mp.HasKeyFile()}
	if _, err := rand.Read(h.salt[:]); err != nil {
		return header{}, fmt.Errorf("generate salt: %w", err)
	}
	if _, err := rand.Read(h.nonce[:]); err != nil {
		return header{}, fmt.Errorf("generate nonce: %w", err)
	}
	wrapping := s.derive(mp, h)
	defer clear(wrapping)
	aead, err := chacha20poly1305.NewX(wrapping)
	if err != nil {
		return header{}, fmt.Errorf("init cipher: %w", err)
	}
	copy(h.wrappedKey[:], aead.Seal(nil, h.nonce[:], key, h.encode()[:offWrappedKey]))
	return h, nil
}

// sealPayload encrypts p under key behind envelope with a fresh payload
// nonce, so every save changes the file's bytes; the whole header is
// authenticated.
func sealPayload(envelope header, key []byte, p payload) ([]byte, error) {
	if _, err := rand.Read(envelope.payloadNonce[:]); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("encode vault: %w", err)
	}
	defer clear(plain)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("init cipher: %w", err)
	}
	hdr := envelope.encode()
	return append(hdr, aead.Seal(nil, envelope.payloadNonce[:], plain, hdr)...), nil
}

// deriveKey is the key that wraps the vault key: Argon2id of the master
// password, and for a key-file vault that output combined with the key
// file's digest through HKDF-SHA256 (the digest as salt), so both are needed
// and neither alone helps (ADR-0011). It returns nil, which opens nothing,
// when the header and mp disagree about a key file.
func deriveKey(mp app.MasterPassword, h header) []byte {
	if h.keyFile != mp.HasKeyFile() {
		return nil
	}
	stretched := argon2.IDKey(mp.Bytes(), h.salt[:], h.params.Time, h.params.MemoryKiB, h.params.Threads, keySize)
	if !h.keyFile {
		return stretched
	}
	defer clear(stretched)
	key, err := hkdf.Key(sha256.New, stretched, mp.KeyFile(), keyFileInfo, keySize)
	if err != nil {
		return nil
	}
	return key
}

// keyFileInfo binds the key-file derivation to its purpose and version.
const keyFileInfo = "save_pwd vault key wrap with key file v1"

// keyFileMismatch tells, before any KDF run, a master password without the
// key file its vault needs (app.ErrKeyFileRequired) from one with a key file
// its vault does not use (app.ErrKeyFileUnused). The header says which; it
// is authenticated only by the unwrap, so a tampered byte can at most change
// which message a wrong credential gets. A vault key, or a header this
// version cannot read, is left to open.
func keyFileMismatch(c app.Credential, raw []byte) error {
	mp, ok := c.Master()
	if !ok {
		return nil
	}
	h, ok := decodeHeader(raw)
	switch {
	case !ok:
		return nil
	case h.keyFile && !mp.HasKeyFile():
		return app.ErrKeyFileRequired
	case !h.keyFile && mp.HasKeyFile():
		return app.ErrKeyFileUnused
	}
	return nil
}

// writeAtomic writes data to a temp file in the vault's directory and renames
// it over the vault, so a failure never leaves a half-written vault. A
// symlinked vault path is resolved once and the target is replaced, so the
// link (e.g. into a synced folder) survives the save.
func (s *Store) writeAtomic(ctx context.Context, data []byte) (err error) {
	target, err := s.target()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), ".vault-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	// The DACL or mode goes on before any byte is written, and rename keeps
	// it, so the vault is never readable by others, not even briefly.
	if err := restrictFile(tmp.Name()); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write vault: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync vault: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close vault: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Checked as late as possible, so the window in which another writer's
	// commit can still be overwritten is the gap to the rename, not the time
	// spent on Argon2 and the write.
	if err := s.checkUnchanged(target); err != nil {
		return err
	}
	if err := s.rename(tmp.Name(), target); err != nil {
		return fmt.Errorf("replace vault: %w", err)
	}
	sum := sha256.Sum256(data)
	s.version = &sum
	return nil
}

// checkUnchanged returns app.ErrVaultChanged when target no longer holds the
// bytes this store last loaded or wrote. A missing, unreadable or oversize
// file counts as changed. It only hashes, so it costs no KDF run and can never
// report app.ErrUnlock.
func (s *Store) checkUnchanged(target string) error {
	if s.version == nil {
		return nil
	}
	raw, err := readLimited(target)
	if err != nil {
		return app.ErrVaultChanged
	}
	if sha256.Sum256(raw) != *s.version {
		return app.ErrVaultChanged
	}
	return nil
}

// target is the file a save replaces: the vault path with symlinks followed,
// or the path itself when nothing exists there yet.
func (s *Store) target() (string, error) {
	resolved, err := s.resolve(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return s.path, nil
	}
	if err != nil {
		return "", fmt.Errorf("resolve vault path: %w", err)
	}
	return resolved, nil
}

// wrapParams is the cost a master-password save wraps the vault key with:
// the store's params, but never below the loaded file's, field by field, so
// a vault tuned up at init (Calibrate) keeps its cost when a later command
// saves it with the defaults.
func (s *Store) wrapParams() Params {
	p := s.params
	if s.envelope != nil {
		e := s.envelope.params
		p.Time = max(p.Time, e.Time)
		p.MemoryKiB = max(p.MemoryKiB, e.MemoryKiB)
		p.Threads = max(p.Threads, e.Threads)
	}
	return p
}
