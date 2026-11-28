// Package encfile stores the vault in one file encrypted with a key derived
// from the master password (Argon2id + XChaCha20-Poly1305).
package encfile

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	// fresh salt and nonce, so any other writer's commit changes the bytes.
	version *[sha256.Size]byte
	// exposed records whether other accounts could read the vault file when
	// this store last loaded it successfully.
	exposed bool
	// key is the vault key the last Load or Rekey handed out, which the store
	// keeps; nil until then. Format v1 encrypts nothing with it: the entries
	// stay under the key derived from the master password.
	key []byte
}

// New returns a store for path that encrypts with p.
func New(path string, p Params) *Store {
	return &Store{path: path, params: p, rename: os.Rename, derive: deriveKey, resolve: filepath.EvalSymlinks}
}

// Create reserves the path with O_EXCL, so an existing vault is never
// overwritten even by a concurrent init, then writes the vault atomically.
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
	data, err := s.seal(mp, toPayload(v))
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

// Save re-encrypts v with a fresh salt and nonce and atomically replaces the
// vault file. After a Load it fails with app.ErrVaultChanged, writing
// nothing, when the file no longer holds the bytes this store last loaded or
// wrote; a store that never loaded skips that check. Only a master password
// can seal a v1 file, so any other credential is app.ErrUnlock, with no KDF
// run and nothing written.
func (s *Store) Save(ctx context.Context, c app.Credential, v domain.Vault) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	mp, ok := c.Master()
	if !ok {
		return app.ErrUnlock
	}
	data, err := s.seal(mp, toPayload(v))
	if err != nil {
		return err
	}
	return s.writeAtomic(ctx, data)
}

// Rekey re-encrypts v under next, as Save does, and draws a new vault key,
// which it keeps and returns; the old key's buffer is wiped. A failed Rekey,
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
	if err := s.Save(ctx, app.MasterCredential(next), v); err != nil {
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

// Load decrypts the vault. Every problem with the file's content yields the
// same app.ErrUnlock, so a wrong password and tampering look alike. On success
// it draws a new vault key, which it keeps and returns.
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
	v, ok := s.decrypt(c, raw)
	if !ok {
		return domain.Vault{}, app.VaultKey{}, app.ErrUnlock
	}
	fresh, err := newVaultKey()
	if err != nil {
		return domain.Vault{}, app.VaultKey{}, err
	}
	key, err := s.retain(fresh)
	if err != nil {
		return domain.Vault{}, app.VaultKey{}, err
	}
	// Hashing the bytes just decrypted, not a second read, leaves no window
	// in which the version and the loaded vault could disagree.
	sum := sha256.Sum256(raw)
	s.version = &sum
	// Judged only after the unlock succeeded, so a wrong password learns
	// nothing about the file's permissions.
	s.exposed = s.targetExposed()
	return v, key, nil
}

// decrypt opens raw with c and rebuilds the vault, reporting false for any
// problem. A v1 file has no vault key, so only a master password opens it:
// any other credential fails before the KDF runs.
func (s *Store) decrypt(c app.Credential, raw []byte) (domain.Vault, bool) {
	mp, ok := c.Master()
	if !ok {
		return domain.Vault{}, false
	}
	plain, ok := s.open(mp, raw)
	if !ok {
		return domain.Vault{}, false
	}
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

func (s *Store) open(mp app.MasterPassword, raw []byte) ([]byte, bool) {
	if len(raw) < minFileSize || len(raw) > maxFileSize {
		return nil, false
	}
	h, ok := decodeHeader(raw)
	if !ok {
		return nil, false
	}
	key := s.derive(mp, h)
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, false
	}
	plain, err := aead.Open(nil, h.nonce[:], raw[headerSize:], raw[:headerSize])
	if err != nil {
		return nil, false
	}
	return plain, true
}

// seal always encrypts with the store's params and a fresh salt and nonce.
func (s *Store) seal(mp app.MasterPassword, p payload) ([]byte, error) {
	h := header{params: s.params}
	if _, err := rand.Read(h.salt[:]); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	if _, err := rand.Read(h.nonce[:]); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("encode vault: %w", err)
	}
	defer clear(plain)
	key := s.derive(mp, h)
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("init cipher: %w", err)
	}
	hdr := h.encode()
	return append(hdr, aead.Seal(nil, h.nonce[:], plain, hdr)...), nil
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
