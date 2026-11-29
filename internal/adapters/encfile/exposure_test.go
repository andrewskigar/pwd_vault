package encfile_test

import (
	"errors"
	"path/filepath"
	"testing"

	"save_pwd/internal/adapters/encfile"
	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

const exposurePassword = "exposure password"

// vaultCreatedAt writes an empty vault at path the way save_pwd init does.
func vaultCreatedAt(t *testing.T, path string) {
	t.Helper()
	if err := encfile.New(path, cheapParams()).Create(t.Context(), master(exposurePassword), domain.NewVault()); err != nil {
		t.Fatalf("Create: %v", err)
	}
}

// exposedAfterLoad unlocks path with a fresh store and reports Exposed.
func exposedAfterLoad(t *testing.T, path string) bool {
	t.Helper()
	store := encfile.New(path, cheapParams())
	if _, _, err := store.Load(t.Context(), app.MasterCredential(master(exposurePassword))); err != nil {
		t.Fatalf("Load %s: %v", path, err)
	}
	return store.Exposed()
}

func TestExposedIsFalseBeforeAnyLoad(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "v.db")
	vaultCreatedAt(t, path)

	if encfile.New(path, cheapParams()).Exposed() {
		t.Fatal("Exposed() = true before any Load, want false")
	}
}

func TestExposedIsFalseWhenTheVaultIsMissing(t *testing.T) {
	t.Parallel()

	store := encfile.New(filepath.Join(t.TempDir(), "missing.db"), cheapParams())

	_, _, err := store.Load(t.Context(), app.MasterCredential(master(exposurePassword)))

	if !errors.Is(err, app.ErrVaultNotFound) {
		t.Fatalf("Load error = %v, want app.ErrVaultNotFound", err)
	}
	if store.Exposed() {
		t.Fatal("Exposed() = true after ErrVaultNotFound, want false")
	}
}

// A vault save_pwd wrote is owner-only on every platform (mode 0600, or the
// protected owner+SYSTEM DACL), so it never counts as exposed.
func TestVaultCreatedBySavePwdIsNotExposed(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "v.db")
	vaultCreatedAt(t, path)

	if exposedAfterLoad(t, path) {
		t.Fatal("Exposed() = true for a vault save_pwd created, want false")
	}
}
