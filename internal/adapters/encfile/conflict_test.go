package encfile_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// vaultWith returns a vault holding one site entry per name.
func vaultWith(t *testing.T, names ...string) domain.Vault {
	t.Helper()
	v := domain.NewVault()
	for _, name := range names {
		if err := v.Add(mustEntry(t, name, domain.KindSite, "")); err != nil {
			t.Fatalf("Add %s: %v", name, err)
		}
	}
	return v
}

// createdVault creates an empty vault at path and returns path.
func createdVault(t *testing.T, path string) string {
	t.Helper()
	if err := newStore(path).Create(t.Context(), master("first password"), domain.NewVault()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	return path
}

// loaded returns a fresh store on path that has loaded the vault.
func loaded(t *testing.T, path string) app.VaultStore {
	t.Helper()
	store := newStore(path)
	if _, _, err := store.Load(t.Context(), app.MasterCredential(master("first password"))); err != nil {
		t.Fatalf("Load %s: %v", path, err)
	}
	return store
}

func readBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}

// assertOnlyNames loads path afresh and checks it holds exactly names.
func assertOnlyNames(t *testing.T, path string, names ...string) {
	t.Helper()
	v, _, err := newStore(path).Load(t.Context(), app.MasterCredential(master("first password")))
	if err != nil {
		t.Fatalf("Load %s: %v", path, err)
	}
	var got []string
	for _, e := range v.Entries() {
		got = append(got, e.Name().String())
	}
	if len(got) != len(names) {
		t.Fatalf("entries = %q, want %q", got, names)
	}
	for i := range names {
		if got[i] != names[i] {
			t.Fatalf("entries = %q, want %q", got, names)
		}
	}
}

func TestSecondWriterIsRefusedAndTheFirstWritersChangeSurvives(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := createdVault(t, filepath.Join(dir, "v.db"))
	first, second := loaded(t, path), loaded(t, path)

	if err := first.Save(t.Context(), app.MasterCredential(master("first password")), vaultWith(t, "github")); err != nil {
		t.Fatalf("first Save: %v", err)
	}
	firstOutput := readBytes(t, path)
	err := second.Save(t.Context(), app.MasterCredential(master("first password")), vaultWith(t, "gitlab"))

	if !errors.Is(err, app.ErrVaultChanged) {
		t.Fatalf("second Save error = %v, want app.ErrVaultChanged", err)
	}
	if !bytes.Equal(readBytes(t, path), firstOutput) {
		t.Fatal("the vault file is not the first writer's output")
	}
	assertNoTempFiles(t, dir)
	assertOnlyNames(t, path, "github")
}

func TestRepeatedSavesOnOneStoreAreNoConflict(t *testing.T) {
	t.Parallel()

	path := createdVault(t, filepath.Join(t.TempDir(), "v.db"))
	store := loaded(t, path)

	if err := store.Save(t.Context(), app.MasterCredential(master("first password")), vaultWith(t, "github")); err != nil {
		t.Fatalf("first Save: %v", err)
	}
	if err := store.Save(t.Context(), app.MasterCredential(master("first password")), vaultWith(t, "github", "gitlab")); err != nil {
		t.Fatalf("second Save: %v", err)
	}

	assertOnlyNames(t, path, "github", "gitlab")
}

func TestSaveAfterTheVaultWasDeletedIsRefusedAndRecreatesNothing(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := createdVault(t, filepath.Join(dir, "v.db"))
	store := loaded(t, path)
	if err := os.Remove(path); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	err := store.Save(t.Context(), app.MasterCredential(master("first password")), vaultWith(t, "github"))

	if !errors.Is(err, app.ErrVaultChanged) {
		t.Fatalf("Save error = %v, want app.ErrVaultChanged", err)
	}
	if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("Lstat: %v, want the deleted vault not recreated", statErr)
	}
	assertNoTempFiles(t, dir)
}

func TestConflictThroughSymlinkKeepsLinkAndLeavesTargetUntouched(t *testing.T) {
	t.Parallel()

	target := createdVault(t, filepath.Join(t.TempDir(), "real.db"))
	link := filepath.Join(t.TempDir(), "link.db")
	symlink(t, target, link)
	viaLink, direct := loaded(t, link), loaded(t, target)
	if err := direct.Save(t.Context(), app.MasterCredential(master("first password")), vaultWith(t, "github")); err != nil {
		t.Fatalf("Save through the target: %v", err)
	}
	otherOutput := readBytes(t, target)

	err := viaLink.Save(t.Context(), app.MasterCredential(master("first password")), vaultWith(t, "gitlab"))

	if !errors.Is(err, app.ErrVaultChanged) {
		t.Fatalf("Save through the link error = %v, want app.ErrVaultChanged", err)
	}
	assertIsSymlinkTo(t, link, target)
	if !bytes.Equal(readBytes(t, target), otherOutput) {
		t.Fatal("the target changed after a refused save")
	}
	assertNoTempFiles(t, filepath.Dir(link))
	assertNoTempFiles(t, filepath.Dir(target))
	assertOnlyNames(t, link, "github")
}
