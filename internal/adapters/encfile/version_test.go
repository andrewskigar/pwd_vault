package encfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// These tests cover the version check from inside the package: through the
// resolve seam where real symlinks need privileges, and with the KDF and
// rename hooks observed.

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}

func mustLoad(t *testing.T, store *Store) {
	t.Helper()
	if _, _, err := store.Load(t.Context(), app.MasterCredential(app.NewMasterPassword([]byte("first password")))); err != nil {
		t.Fatalf("Load: %v", err)
	}
}

func assertNoTemp(t *testing.T, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		if leftovers, _ := filepath.Glob(filepath.Join(dir, ".vault-*.tmp")); len(leftovers) != 0 {
			t.Fatalf("temp files left behind in %s: %v", dir, leftovers)
		}
	}
}

func TestConflictIsCheckedOnTheResolvedTarget(t *testing.T) {
	t.Parallel()

	store, linkPath, target, renames := resolvedStore(t)
	// A reader sees a symlink's target bytes, so the stand-in mirrors them
	// for the Load; the check must still hash the resolved target.
	if err := os.WriteFile(linkPath, mustRead(t, target), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	linkBefore := mustRead(t, linkPath)
	other := New(target, Params{Time: 1, MemoryKiB: 64, Threads: 1})
	mustLoad(t, store)
	mustLoad(t, other)
	mp := app.NewMasterPassword([]byte("first password"))
	if err := other.Save(t.Context(), app.MasterCredential(mp), oneEntryVault(t)); err != nil {
		t.Fatalf("other Save: %v", err)
	}
	otherOutput := mustRead(t, target)
	*renames = nil

	err := store.Save(t.Context(), app.MasterCredential(mp), domain.NewVault())

	if !errors.Is(err, app.ErrVaultChanged) {
		t.Fatalf("Save error = %v, want app.ErrVaultChanged", err)
	}
	if len(*renames) != 0 {
		t.Fatalf("renames = %+v, want none", *renames)
	}
	if !bytes.Equal(mustRead(t, linkPath), linkBefore) {
		t.Fatal("the link path changed")
	}
	if !bytes.Equal(mustRead(t, target), otherOutput) {
		t.Fatal("the target changed after a refused save")
	}
	assertNoTemp(t, filepath.Dir(linkPath), filepath.Dir(target))
}

// countingKDF runs the real Argon2id and counts the derivations.
type countingKDF struct{ calls int }

func (k *countingKDF) derive(mp app.MasterPassword, h header) []byte {
	k.calls++
	return deriveKey(mp, h)
}

func TestVersionCheckRunsNoKDFAndIsNeverTheUnlockError(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "v.db")
	mp := app.NewMasterPassword([]byte("first password"))
	if err := New(path, Params{Time: 1, MemoryKiB: 64, Threads: 1}).Create(t.Context(), mp, domain.NewVault()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	store := New(path, Params{Time: 1, MemoryKiB: 64, Threads: 1})
	other := New(path, Params{Time: 1, MemoryKiB: 64, Threads: 1})
	mustLoad(t, store)
	mustLoad(t, other)
	if err := other.Save(t.Context(), app.MasterCredential(mp), oneEntryVault(t)); err != nil {
		t.Fatalf("other Save: %v", err)
	}
	kdf := &countingKDF{}
	store.derive = kdf.derive

	err := store.Save(t.Context(), app.MasterCredential(mp), domain.NewVault())

	if !errors.Is(err, app.ErrVaultChanged) || errors.Is(err, app.ErrUnlock) {
		t.Fatalf("Save error = %v, want app.ErrVaultChanged and not app.ErrUnlock", err)
	}
	// One derivation encrypts the new vault; the check itself adds none.
	if kdf.calls != 1 {
		t.Fatalf("KDF calls = %d, want 1 (sealing only)", kdf.calls)
	}
}

func TestFailedRenameAfterLoadIsTheRenameErrorAndKeepsTheVersion(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "v.db")
	mp := app.NewMasterPassword([]byte("first password"))
	store := New(path, Params{Time: 1, MemoryKiB: 64, Threads: 1})
	if err := store.Create(t.Context(), mp, domain.NewVault()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	mustLoad(t, store)
	before := mustRead(t, path)
	injected := errors.New("injected rename failure")
	store.rename = func(string, string) error { return injected }

	err := store.Save(t.Context(), app.MasterCredential(mp), oneEntryVault(t))

	if !errors.Is(err, injected) || errors.Is(err, app.ErrVaultChanged) {
		t.Fatalf("Save error = %v, want the rename error and not app.ErrVaultChanged", err)
	}
	if !bytes.Equal(mustRead(t, path), before) {
		t.Fatal("the vault file changed after a failed rename")
	}
	assertNoTemp(t, dir)
	// The file is still the one loaded, so a retry is no conflict.
	store.rename = os.Rename
	if err := store.Save(t.Context(), app.MasterCredential(mp), oneEntryVault(t)); err != nil {
		t.Fatalf("retry Save: %v", err)
	}
}
