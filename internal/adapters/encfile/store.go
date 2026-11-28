// Package encfile stores the vault in one file encrypted under a random vault
// key, which a key derived from the master password wraps (Argon2id +
// XChaCha20-Poly1305).
package encfile

import (
	"bytes"
	"context"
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
	// rename replaces the vault with the finished temp file; tests swap it
	// to inject a failure at the last step of a save.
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
	// envelope is the format 2 header of the last file this store loaded or
	// saved, whose params, salt and wrapped key a key save keeps byte for
	// byte; nil until then and after a format 1 Load.
	envelope *header
	// legacy records that the last Load opened a format 1 file no save has
	// upgraded since.
	legacy bool
}

// New returns a store for path that encrypts with p.
func New(path string, p Params) *Store {
	return &Store{path: path, params: p, rename: os.Rename, derive: deriveKey, resolve: filepath.EvalSymlinks}
}

// Create reserves the path with O_EXCL, so an existing vault is never
// overwritten even by a concurrent init, then writes the vault atomically
// under a new random vault key wrapped by mp. The store does not keep that
// key: it is wiped after the write.
func (s *Store) Create(ctx context.Context, mp app.MasterPassword, v domain.Vault) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.makeDir(); err != nil {
		return err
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
	data, _, err := s.seal(mp, key, toPayload(v))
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
//     loaded; this also upgrades a format 1 file;
//   - with a vault key, which must be the loaded key of a format 2 file, it
//     keeps the stored envelope byte for byte and runs no KDF.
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
	s.legacy = false
	return nil
}

// Rekey writes v under a new random vault key wrapped by next, with a fresh
// salt, wrap nonce and payload nonce and the store's params, then keeps and
// returns that key; the old key's buffer is wiped. A failed Rekey,
// app.ErrVaultChanged included, keeps the old key.
func (s *Store) Rekey(ctx context.Context, next app.MasterPassword, v domain.Vault) (app.VaultKey, error) {
	if err := ctx.Err(); err != nil {
		return app.VaultKey{}, err
	}
	// Drawn before the write, so a failure here leaves the file untouched.
	fresh, err := newVaultKey()
	if err != nil {
		return app.VaultKey{}, err
	}
	if err := s.writeWrapped(ctx, next, fresh, v); err != nil {
		clear(fresh)
		return app.VaultKey{}, err
	}
	return s.retain(fresh)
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
// alike. A vault key opens only a format 2 file, and runs no KDF. On success
// it keeps and returns the vault key later saves encrypt under: the file's
// own, or for a format 1 file a new random key its first save will wrap.
func (s *Store) Load(ctx context.Context, c app.Credential) (domain.Vault, app.VaultKey, error) {
	s.exposed = false
	s.legacy = false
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
	o, ok := s.open(c, raw)
	if !ok {
		return domain.Vault{}, app.VaultKey{}, app.ErrUnlock
	}
	v, ok := decodeVault(o.plain)
	if !ok {
		clear(o.key)
		return domain.Vault{}, app.VaultKey{}, app.ErrUnlock
	}
	if o.key == nil {
		if o.key, err = newVaultKey(); err != nil {
			return domain.Vault{}, app.VaultKey{}, err
		}
	}
	key, err := s.retain(o.key)
	if err != nil {
		return domain.Vault{}, app.VaultKey{}, err
	}
	s.envelope = o.envelope
	s.legacy = o.envelope == nil
	// Hashing the bytes just decrypted, not a second read, leaves no window
	// in which the version and the loaded vault could disagree.
	sum := sha256.Sum256(raw)
	s.version = &sum
	// Judged only after the unlock succeeded, so a wrong password learns
	// nothing about the file's permissions.
	s.exposed = s.targetExposed()
	return v, key, nil
}

// Legacy reports whether the last Load opened a format 1 file that no save
// has upgraded since. It is false before a successful Load, after a failed
// one, and after any successful save.
func (s *Store) Legacy() bool { return s.legacy }

// opened is a decrypted file: its plaintext and, for format 2, its vault key
// in a store-owned buffer and its envelope. Format 1 has neither.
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
	h, ok := decodeHeader(raw)
	if !ok {
		return opened{}, false
	}
	if h.version == formatV1 {
		return s.openV1(c, h, raw)
	}
	return s.openV2(c, h, raw)
}

// openV1 decrypts a format 1 file, whose payload is sealed under the key
// derived from the master password. It has no vault key, so any other
// credential fails before the KDF runs.
func (s *Store) openV1(c app.Credential, h header, raw []byte) (opened, bool) {
	mp, ok := c.Master()
	if !ok || len(raw) < minFileSizeV1 {
		return opened{}, false
	}
	wrapping := s.derive(mp, h)
	defer clear(wrapping)
	plain, ok := openSealed(wrapping, h.nonce, raw[headerSizeV1:], raw[:headerSizeV1])
	return opened{plain: plain}, ok
}

// openV2 decrypts a format 2 file with its vault key, which c either is or
// unwraps.
func (s *Store) openV2(c app.Credential, h header, raw []byte) (opened, bool) {
	if len(raw) < minFileSize {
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

// seal encrypts p under key behind a new format 2 envelope that wraps key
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
	h := header{version: formatV2, params: s.params}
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

func deriveKey(mp app.MasterPassword, h header) []byte {
	return argon2.IDKey(mp.Bytes(), h.salt[:], h.params.Time, h.params.MemoryKiB, h.params.Threads, keySize)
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
