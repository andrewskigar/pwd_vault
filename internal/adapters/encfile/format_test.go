package encfile

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"nook/internal/app"
)

// The vault format (ADR-0005): a random vault key encrypts the payload and the master
// password only wraps it. Offsets below are written out from the spec's table
// rather than taken from the production constants, so a wrong constant cannot
// agree with itself.

var (
	cheapCost    = Params{Time: 1, MemoryKiB: 64, Threads: 1}
	strongerCost = Params{Time: 2, MemoryKiB: 128, Threads: 1}
)

func firstPassword() app.MasterPassword { return app.NewMasterPassword([]byte("first password")) }

// sealedVault creates a vault holding one entry with sealed secrets under "first password" with
// the cheap params and returns its path, its bytes and a copy of its vault
// key, as a master-password Load reveals it.
func sealedVault(t *testing.T) (string, []byte, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "v.db")
	createWithEntries(t, path, cheapCost, firstPassword(), entrySpec{"github", "s3cret", "2FA codes"})
	raw := mustRead(t, path)
	_, key, err := New(path, cheapCost).Load(t.Context(), app.MasterCredential(firstPassword()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return path, raw, bytes.Clone(key.Bytes())
}

// keyCredential wraps a copy of b, so the caller's buffer is never the one a
// store sees.
func keyCredential(t *testing.T, b []byte) app.Credential {
	t.Helper()
	k, err := app.NewVaultKey(bytes.Clone(b))
	if err != nil {
		t.Fatalf("NewVaultKey: %v", err)
	}
	return app.KeyCredential(k)
}

func openSealedForTest(t *testing.T, key, nonce, sealed, ad []byte) []byte {
	t.Helper()
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatalf("NewX: %v", err)
	}
	plain, err := aead.Open(nil, nonce, sealed, ad)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return plain
}

func headerParams(raw []byte) Params {
	return Params{
		Time:      binary.BigEndian.Uint32(raw[12:16]),
		MemoryKiB: binary.BigEndian.Uint32(raw[16:20]),
		Threads:   raw[20],
	}
}

func assertLoads(t *testing.T, path string, c app.Credential) {
	t.Helper()
	v, _, err := New(path, cheapCost).Load(t.Context(), c)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if v.Len() != 1 {
		t.Fatalf("loaded %d entries, want 1", v.Len())
	}
}

func assertUnlockError(t *testing.T, path string, c app.Credential) {
	t.Helper()
	if _, _, err := New(path, cheapCost).Load(t.Context(), c); !errors.Is(err, app.ErrUnlock) {
		t.Fatalf("Load error = %v, want app.ErrUnlock", err)
	}
}

func TestCreateWritesTheVaultLayout(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "v.db")

	if err := New(path, cheapCost).Create(t.Context(), firstPassword()); err != nil {
		t.Fatalf("Create: %v", err)
	}

	raw := mustRead(t, path)
	if len(raw) < 134+16 {
		t.Fatalf("vault is %d bytes, want at least 150", len(raw))
	}
	if string(raw[:8]) != "NOOK_VLT" {
		t.Errorf("magic = %q, want NOOK_VLT", raw[:8])
	}
	if got := binary.BigEndian.Uint16(raw[8:10]); got != 1 {
		t.Errorf("format version = %d, want 1", got)
	}
	if raw[10] != 1 || raw[11] != 1 || raw[37] != 1 {
		t.Errorf("unlock, KDF, AEAD ids = %d, %d, %d, want 1, 1, 1", raw[10], raw[11], raw[37])
	}
	if got := headerParams(raw); got != cheapCost {
		t.Errorf("header params = %+v, want %+v", got, cheapCost)
	}
	// The 48-byte wrapped key at 62 opens under Argon2id of the password over
	// the salt at 21, with the wrap nonce at 38 and bytes [0,62) authenticated;
	// the payload at 134 opens under that key with the nonce at 110 and the
	// whole header authenticated.
	wrapping := argon2.IDKey([]byte("first password"), raw[21:37], 1, 64, 1, 32)
	vaultKey := openSealedForTest(t, wrapping, raw[38:62], raw[62:110], raw[:62])
	if len(vaultKey) != 32 {
		t.Fatalf("unwrapped vault key is %d bytes, want 32", len(vaultKey))
	}
	var p payload
	if err := json.Unmarshal(openSealedForTest(t, vaultKey, raw[110:134], raw[134:], raw[:134]), &p); err != nil {
		t.Fatalf("payload: %v", err)
	}
	if len(p.Entries) != 0 {
		t.Fatalf("payload entries = %+v, want none: Create writes an empty vault", p.Entries)
	}
	if v, _, err := New(path, cheapCost).Load(t.Context(), app.MasterCredential(firstPassword())); err != nil || v.Len() != 0 {
		t.Fatalf("Load = %d entries, %v; want the empty vault", v.Len(), err)
	}
}

func TestTwoCreatesUnderOnePasswordWrapDifferentKeys(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	var raws, keys [2][]byte
	for i := range raws {
		path := filepath.Join(dir, []string{"a.db", "b.db"}[i])
		if err := New(path, cheapCost).Create(t.Context(), firstPassword()); err != nil {
			t.Fatalf("Create: %v", err)
		}
		raws[i] = mustRead(t, path)
		_, key, err := New(path, cheapCost).Load(t.Context(), app.MasterCredential(firstPassword()))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		keys[i] = key.Bytes()
	}

	if bytes.Equal(raws[0][62:110], raws[1][62:110]) {
		t.Error("two vaults share a wrapped key")
	}
	if bytes.Equal(keys[0], keys[1]) {
		t.Error("two vaults share a vault key")
	}
	if bytes.Equal(raws[0][110:134], raws[1][110:134]) {
		t.Error("two vaults share a payload nonce")
	}
}

func TestFlippingAnyHeaderByteIsTheUnlockError(t *testing.T) {
	t.Parallel()

	path, original, key := sealedVault(t)
	credentials := map[string]app.Credential{
		"master password": app.MasterCredential(firstPassword()),
		"vault key":       keyCredential(t, key),
	}
	store := New(path, cheapCost)
	otherVersion := bytes.Clone(original)
	binary.BigEndian.PutUint16(otherVersion[8:], 2)
	forgeries := map[string][]byte{"version rewritten to 2": otherVersion}
	for offset := range 134 {
		tampered := bytes.Clone(original)
		tampered[offset] ^= 0xFF
		forgeries[fmt.Sprintf("offset %d", offset)] = tampered
	}

	for name, forged := range forgeries {
		if err := os.WriteFile(path, forged, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		for kind, c := range credentials {
			if _, _, err := store.Load(t.Context(), c); !errors.Is(err, app.ErrUnlock) {
				t.Fatalf("%s, %s: Load error = %v, want app.ErrUnlock", name, kind, err)
			}
		}
	}
}

func TestLoadWithTheVaultKeyRunsNoKDF(t *testing.T) {
	t.Parallel()

	path, _, key := sealedVault(t)
	store := New(path, cheapCost)
	kdf := &countingKDF{}
	store.derive = kdf.derive

	v, loaded, err := store.Load(t.Context(), keyCredential(t, key))

	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if v.Len() != 1 || !bytes.Equal(loaded.Bytes(), key) {
		t.Fatalf("Load returned %d entries and another key, want 1 and the same key", v.Len())
	}
	if kdf.calls != 0 {
		t.Fatalf("KDF ran %d times, want none", kdf.calls)
	}
}

func TestLoadWithAWrongVaultKeyIsTheUnlockError(t *testing.T) {
	t.Parallel()

	path, _, _ := sealedVault(t)
	store := New(path, cheapCost)
	kdf := &countingKDF{}
	store.derive = kdf.derive

	_, _, err := store.Load(t.Context(), app.KeyCredential(someVaultKey(t)))

	if !errors.Is(err, app.ErrUnlock) || kdf.calls != 0 {
		t.Fatalf("Load error = %v with %d KDF runs, want app.ErrUnlock and none", err, kdf.calls)
	}
}

func TestKeySaveKeepsTheEnvelopeAndRunsNoKDF(t *testing.T) {
	t.Parallel()

	path, before, key := sealedVault(t)
	store := New(path, cheapCost)
	kdf := &countingKDF{}
	store.derive = kdf.derive
	v, loaded, err := store.Load(t.Context(), keyCredential(t, key))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if err := store.Save(t.Context(), app.KeyCredential(loaded), v); err != nil {
		t.Fatalf("Save: %v", err)
	}

	if kdf.calls != 0 {
		t.Fatalf("KDF ran %d times, want none", kdf.calls)
	}
	after := mustRead(t, path)
	if !bytes.Equal(after[:110], before[:110]) {
		t.Error("bytes [0,110) changed")
	}
	if bytes.Equal(after[110:134], before[110:134]) {
		t.Error("the payload nonce did not change")
	}
	if bytes.Equal(after, before) {
		t.Error("the file did not change")
	}
	assertLoads(t, path, app.MasterCredential(firstPassword()))
	assertLoads(t, path, keyCredential(t, key))
}

func TestKeySaveIsRefusedWithoutTheLoadedKey(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		setup func(t *testing.T) (*Store, app.Credential)
	}{
		{name: "another key after a key load", setup: func(t *testing.T) (*Store, app.Credential) {
			path, _, key := sealedVault(t)
			store := New(path, cheapCost)
			if _, _, err := store.Load(t.Context(), keyCredential(t, key)); err != nil {
				t.Fatalf("Load: %v", err)
			}
			return store, app.KeyCredential(someVaultKey(t))
		}},
		{name: "the vault's key on a store that never loaded", setup: func(t *testing.T) (*Store, app.Credential) {
			path, _, key := sealedVault(t)
			return New(path, cheapCost), keyCredential(t, key)
		}},
		{name: "the loaded key after it was wiped", setup: func(t *testing.T) (*Store, app.Credential) {
			path, _, key := sealedVault(t)
			store := New(path, cheapCost)
			_, loaded, err := store.Load(t.Context(), keyCredential(t, key))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			loaded.Wipe()
			return store, app.KeyCredential(loaded)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, c := tt.setup(t)
			before := mustRead(t, store.path)
			kdf := &countingKDF{}
			store.derive = kdf.derive

			err := store.Save(t.Context(), c, oneEntryVault(t))

			if !errors.Is(err, app.ErrUnlock) || kdf.calls != 0 {
				t.Fatalf("Save error = %v with %d KDF runs, want app.ErrUnlock and none", err, kdf.calls)
			}
			if !bytes.Equal(mustRead(t, store.path), before) {
				t.Fatal("the vault file changed")
			}
			assertNoTemp(t, filepath.Dir(store.path))
		})
	}
}

func TestMasterSaveAfterTheLoadedKeyWasWipedWritesNothing(t *testing.T) {
	t.Parallel()

	path, before, _ := sealedVault(t)
	store := New(path, cheapCost)
	v, loaded, err := store.Load(t.Context(), app.MasterCredential(firstPassword()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	loaded.Wipe()

	err = store.Save(t.Context(), app.MasterCredential(firstPassword()), v)

	if !errors.Is(err, app.ErrUnlock) {
		t.Fatalf("Save error = %v, want app.ErrUnlock", err)
	}
	if !bytes.Equal(mustRead(t, path), before) {
		t.Fatal("the vault file changed")
	}
	assertNoTemp(t, filepath.Dir(path))
}

func TestMasterSaveRewrapsTheSameKeyUnderAFreshSaltAndTheSavingStoresParams(t *testing.T) {
	t.Parallel()

	path, before, _ := sealedVault(t)
	store := New(path, strongerCost)
	v, loaded, err := store.Load(t.Context(), app.MasterCredential(firstPassword()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	key := bytes.Clone(loaded.Bytes())

	if err := store.Save(t.Context(), app.MasterCredential(firstPassword()), v); err != nil {
		t.Fatalf("Save: %v", err)
	}

	after := mustRead(t, path)
	if bytes.Equal(after[21:37], before[21:37]) {
		t.Error("the salt did not change")
	}
	if bytes.Equal(after[38:62], before[38:62]) {
		t.Error("the wrap nonce did not change")
	}
	if got := headerParams(after); got != strongerCost {
		t.Errorf("header params = %+v, want the saving store's %+v", got, strongerCost)
	}
	assertLoads(t, path, keyCredential(t, key))
	assertLoads(t, path, app.MasterCredential(firstPassword()))
}

func TestRekeyWritesANewVaultKey(t *testing.T) {
	t.Parallel()

	path, _, _ := sealedVault(t)
	store := New(path, cheapCost)
	v, loaded, err := store.Load(t.Context(), app.MasterCredential(firstPassword()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	previous := bytes.Clone(loaded.Bytes())
	next := app.NewMasterPassword([]byte("next password"))

	_, key, err := store.Rekey(t.Context(), next, v)

	if err != nil {
		t.Fatalf("Rekey: %v", err)
	}
	assertLoads(t, path, app.MasterCredential(next))
	assertLoads(t, path, keyCredential(t, key.Bytes()))
	assertUnlockError(t, path, keyCredential(t, previous))
	assertUnlockError(t, path, app.MasterCredential(firstPassword()))
	if !bytes.Equal(loaded.Bytes(), make([]byte, app.VaultKeySize)) {
		t.Fatal("the key Load returned was not zeroed")
	}
}

func TestAnotherWritersCommitIsAConflictForKeyAndPasswordSaves(t *testing.T) {
	t.Parallel()

	byMaster := func(*testing.T, []byte) app.Credential { return app.MasterCredential(firstPassword()) }
	tests := []struct {
		name         string
		mine, theirs func(*testing.T, []byte) app.Credential
	}{
		{name: "key save after their password save", mine: keyCredential, theirs: byMaster},
		{name: "password save after their key save", mine: byMaster, theirs: keyCredential},
		{name: "key save after their key save", mine: keyCredential, theirs: keyCredential},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, _, key := sealedVault(t)
			mine, theirs := New(path, cheapCost), New(path, cheapCost)
			v, _, err := mine.Load(t.Context(), tt.mine(t, key))
			if err != nil {
				t.Fatalf("my Load: %v", err)
			}
			theirVault, _, err := theirs.Load(t.Context(), tt.theirs(t, key))
			if err != nil {
				t.Fatalf("their Load: %v", err)
			}
			if err := theirs.Save(t.Context(), tt.theirs(t, key), theirVault); err != nil {
				t.Fatalf("their Save: %v", err)
			}
			theirOutput := mustRead(t, path)

			err = mine.Save(t.Context(), tt.mine(t, key), v)

			if !errors.Is(err, app.ErrVaultChanged) {
				t.Fatalf("my Save error = %v, want app.ErrVaultChanged", err)
			}
			if !bytes.Equal(mustRead(t, path), theirOutput) {
				t.Fatal("the vault file is not their output")
			}
			assertNoTemp(t, filepath.Dir(path))
		})
	}
}

func TestConsecutiveKeySavesOnOneStoreAreNoConflict(t *testing.T) {
	t.Parallel()

	path, _, key := sealedVault(t)
	store := New(path, cheapCost)
	v, loaded, err := store.Load(t.Context(), keyCredential(t, key))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	for i := range 2 {
		if err := store.Save(t.Context(), app.KeyCredential(loaded), v); err != nil {
			t.Fatalf("Save %d: %v", i, err)
		}
	}
}

// keepingKDF runs the real Argon2id and keeps every key it hands out, so a
// test can check that the store wiped each one after use.
type keepingKDF struct{ keys [][]byte }

func (k *keepingKDF) derive(mp app.MasterPassword, h header) []byte {
	key := deriveKey(mp, h)
	k.keys = append(k.keys, key)
	return key
}

func TestWrappingKeysAreWipedAfterUse(t *testing.T) {
	t.Parallel()

	store := New(filepath.Join(t.TempDir(), "v.db"), cheapCost)
	kdf := &keepingKDF{}
	store.derive = kdf.derive

	if err := store.Create(t.Context(), firstPassword()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	v, _, err := store.Load(t.Context(), app.MasterCredential(firstPassword()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := store.Save(t.Context(), app.MasterCredential(firstPassword()), v); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, _, err := store.Rekey(t.Context(), app.NewMasterPassword([]byte("next password")), v); err != nil {
		t.Fatalf("Rekey: %v", err)
	}

	if len(kdf.keys) != 4 {
		t.Fatalf("KDF ran %d times, want 4", len(kdf.keys))
	}
	for i, key := range kdf.keys {
		if !bytes.Equal(key, make([]byte, keySize)) {
			t.Fatalf("wrapping key %d was not wiped", i)
		}
	}
}
