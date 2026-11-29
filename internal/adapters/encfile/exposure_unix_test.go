//go:build unix

package encfile_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"save_pwd/internal/adapters/encfile"
	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// vaultWithMode creates a vault and then sets mode, as a copy, a restore or a
// sync tool might leave it.
func vaultWithMode(t *testing.T, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "v.db")
	vaultCreatedAt(t, path)
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %v: %v", mode, err)
	}
	return path
}

func TestExposedFollowsGroupAndOtherModeBits(t *testing.T) {
	t.Parallel()

	tests := []struct {
		mode os.FileMode
		want bool
	}{
		{mode: 0o644, want: true},
		{mode: 0o640, want: true},
		{mode: 0o604, want: true},
		{mode: 0o600, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.mode.String(), func(t *testing.T) {
			path := vaultWithMode(t, tt.mode)

			if got := exposedAfterLoad(t, path); got != tt.want {
				t.Fatalf("Exposed() = %v for mode %v, want %v", got, tt.mode, tt.want)
			}
		})
	}
}

func TestWrongPasswordOnExposedVaultIsNotReportedExposed(t *testing.T) {
	t.Parallel()

	store := encfile.New(vaultWithMode(t, 0o644), cheapParams())

	_, _, err := store.Load(t.Context(), app.MasterCredential(master("not the password")))

	if !errors.Is(err, app.ErrUnlock) {
		t.Fatalf("Load error = %v, want app.ErrUnlock", err)
	}
	if store.Exposed() {
		t.Fatal("Exposed() = true after ErrUnlock, want false")
	}
}

func TestFailedLoadClearsAnEarlierExposure(t *testing.T) {
	t.Parallel()

	store := encfile.New(vaultWithMode(t, 0o644), cheapParams())
	if _, _, err := store.Load(t.Context(), app.MasterCredential(master(exposurePassword))); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !store.Exposed() {
		t.Fatal("Exposed() = false after loading a 0644 vault, want true")
	}

	if _, _, err := store.Load(t.Context(), app.MasterCredential(master("not the password"))); !errors.Is(err, app.ErrUnlock) {
		t.Fatalf("second Load error = %v, want app.ErrUnlock", err)
	}

	if store.Exposed() {
		t.Fatal("Exposed() = true after a failed Load, want false")
	}
}

// A symlink's own mode is always 0777 on Linux, so only judging the target
// gives a meaningful answer.
func TestExposedJudgesTheSymlinkTarget(t *testing.T) {
	t.Parallel()

	tests := []struct {
		mode os.FileMode
		want bool
	}{
		{mode: 0o644, want: true},
		{mode: 0o600, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.mode.String(), func(t *testing.T) {
			target := vaultWithMode(t, tt.mode)
			link := filepath.Join(t.TempDir(), "link.db")
			symlink(t, target, link)

			if got := exposedAfterLoad(t, link); got != tt.want {
				t.Fatalf("Exposed() through a link to a %v target = %v, want %v", tt.mode, got, tt.want)
			}
		})
	}
}

func TestSaveRepairsAnExposedVault(t *testing.T) {
	t.Parallel()

	path := vaultWithMode(t, 0o644)
	store := encfile.New(path, cheapParams())
	if _, _, err := store.Load(t.Context(), app.MasterCredential(master(exposurePassword))); err != nil {
		t.Fatalf("Load: %v", err)
	}

	if err := store.Save(t.Context(), app.MasterCredential(master(exposurePassword)), domain.NewVault()); err != nil {
		t.Fatalf("Save: %v", err)
	}

	if exposedAfterLoad(t, path) {
		t.Fatal("Exposed() = true after a save, want false: the save writes the vault owner-only")
	}
}
