package encfile_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"save_pwd/internal/adapters/encfile"
	"save_pwd/internal/app"
)

const offUnlockByte = 10

func digestOf(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

// withKeyFile is master(pw) with the digest of a key file holding content;
// each call gets its own buffers, since Wipe clears them.
func withKeyFile(pw, content string) app.MasterPassword {
	return master(pw).WithKeyFile(digestOf(content))
}

func unlockByte(t *testing.T, path string) byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw[offUnlockByte]
}

func load(t *testing.T, path string, mp app.MasterPassword) error {
	t.Helper()
	_, _, err := encfile.New(path, cheapParams()).Load(t.Context(), app.MasterCredential(mp))
	return err
}

func TestKeyFileVaultNeedsBothThePasswordAndTheFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "v.db")
	if err := encfile.New(path, cheapParams()).Create(t.Context(), withKeyFile("first password", "key file bytes")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if got := unlockByte(t, path); got != 2 {
		t.Fatalf("unlock method byte = %d, want 2 (password and key file)", got)
	}

	if err := load(t, path, withKeyFile("first password", "key file bytes")); err != nil {
		t.Fatalf("Load with both: %v", err)
	}
	for name, tt := range map[string]struct {
		mp   app.MasterPassword
		want error
	}{
		"no key file":        {mp: master("first password"), want: app.ErrKeyFileRequired},
		"another key file":   {mp: withKeyFile("first password", "other bytes"), want: app.ErrUnlock},
		"the wrong password": {mp: withKeyFile("wrong password", "key file bytes"), want: app.ErrUnlock},
	} {
		if err := load(t, path, tt.mp); !errors.Is(err, tt.want) {
			t.Errorf("%s: Load error = %v, want %v", name, err, tt.want)
		}
	}
}

func TestAPasswordVaultRefusesAKeyFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "v.db")
	if err := encfile.New(path, cheapParams()).Create(t.Context(), master("first password")); err != nil {
		t.Fatal(err)
	}
	if got := unlockByte(t, path); got != 1 {
		t.Fatalf("unlock method byte = %d, want 1 (password only)", got)
	}
	if err := load(t, path, withKeyFile("first password", "key file bytes")); !errors.Is(err, app.ErrKeyFileUnused) {
		t.Fatalf("Load error = %v, want ErrKeyFileUnused", err)
	}
}

// A save under the vault key keeps the envelope, so the vault still needs
// its key file afterwards.
func TestAKeySaveKeepsTheKeyFileRequirement(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "v.db")
	if err := encfile.New(path, cheapParams()).Create(t.Context(), withKeyFile("first password", "kf")); err != nil {
		t.Fatal(err)
	}
	store := encfile.New(path, cheapParams())
	v, key, err := store.Load(t.Context(), app.MasterCredential(withKeyFile("first password", "kf")))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(t.Context(), app.KeyCredential(key), v); err != nil {
		t.Fatalf("key save: %v", err)
	}
	if got := unlockByte(t, path); got != 2 {
		t.Fatalf("unlock method byte after a key save = %d, want 2", got)
	}
	if err := load(t, path, withKeyFile("first password", "kf")); err != nil {
		t.Fatalf("Load after a key save: %v", err)
	}
}

func TestRekeyAddsAndRemovesAKeyFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "v.db")
	if err := encfile.New(path, cheapParams()).Create(t.Context(), master("first password")); err != nil {
		t.Fatal(err)
	}

	rekey := func(current, next app.MasterPassword) {
		t.Helper()
		store := encfile.New(path, cheapParams())
		v, _, err := store.Load(t.Context(), app.MasterCredential(current))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if _, _, err := store.Rekey(t.Context(), next, v); err != nil {
			t.Fatalf("Rekey: %v", err)
		}
	}

	rekey(master("first password"), withKeyFile("second password", "kf"))
	if err := load(t, path, master("second password")); !errors.Is(err, app.ErrKeyFileRequired) {
		t.Fatalf("after adding a key file, password alone: %v, want ErrKeyFileRequired", err)
	}
	if err := load(t, path, withKeyFile("second password", "kf")); err != nil {
		t.Fatalf("after adding a key file: %v", err)
	}

	rekey(withKeyFile("second password", "kf"), master("third password"))
	if err := load(t, path, master("third password")); err != nil {
		t.Fatalf("after removing the key file: %v", err)
	}
	if got := unlockByte(t, path); got != 1 {
		t.Fatalf("unlock method byte = %d, want 1", got)
	}
}

// Flipping the method byte cannot open anything: the byte is authenticated
// with the wrapped key, and the derivation differs.
func TestATamperedMethodByteStillDoesNotUnlock(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "v.db")
	if err := encfile.New(path, cheapParams()).Create(t.Context(), master("first password")); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	raw = bytes.Clone(raw)
	raw[offUnlockByte] = 2
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := load(t, path, withKeyFile("first password", "anything")); !errors.Is(err, app.ErrUnlock) {
		t.Fatalf("Load error = %v, want ErrUnlock", err)
	}
}
