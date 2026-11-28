package app_test

import (
	"errors"
	"strings"
	"testing"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// currentMaster is the password seededForUpdate's vault is opened with.
const currentMaster = "master"

func openedSession(t *testing.T) (*app.Service, *app.Session, *memStore) {
	t.Helper()
	svc, _, store := seededForUpdate(t)
	sess, err := svc.Open(t.Context(), app.MasterCredential(app.NewMasterPassword([]byte(currentMaster))))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return svc, sess, store
}

func assertSavedWith(t *testing.T, store *memStore, want ...string) {
	t.Helper()
	if strings.Join(store.savedWith, "|") != strings.Join(want, "|") || store.saves != len(want) {
		t.Fatalf("saves = %d with passwords %q, want %q", store.saves, store.savedWith, want)
	}
}

func TestChangeMasterSavesOnceWithTheNewPasswordAndKeepsUsingIt(t *testing.T) {
	_, sess, store := openedSession(t)

	err := sess.ChangeMaster(t.Context(), app.NewMasterPassword([]byte("brand new master")))

	if err != nil {
		t.Fatalf("ChangeMaster: %v", err)
	}
	assertSavedWith(t, store, "brand new master")
	if got := store.vault.Len(); got != 1 {
		t.Fatalf("saved vault holds %d entries, want the GitHub entry kept", got)
	}

	if _, err := sess.Add(t.Context(), draft(t, "gitlab")); err != nil {
		t.Fatalf("Add after ChangeMaster: %v", err)
	}
	assertSavedWith(t, store, "brand new master", "brand new master")
}

// Init and ChangeMaster share one minimum, counted in characters (runes).
func TestInitAndChangeMasterShareTheMinimumLength(t *testing.T) {
	tests := []struct {
		name   string
		secret string
		want   error
	}{
		{name: "7 ASCII", secret: "abcd123", want: app.ErrWeakMaster},
		{name: "7 runes in 9 bytes", secret: "pässwör", want: app.ErrWeakMaster},
		{name: "8 ASCII", secret: "abcd1234", want: nil},
		{name: "8 runes in 10 bytes", secret: "pässwörd", want: nil},
	}
	for _, tt := range tests {
		t.Run("Init/"+tt.name, func(t *testing.T) {
			store := &memStore{}
			err := app.NewService(store, fixedClock).Init(t.Context(), app.NewMasterPassword([]byte(tt.secret)))

			if !errors.Is(err, tt.want) {
				t.Fatalf("Init error = %v, want %v", err, tt.want)
			}
		})
		t.Run("ChangeMaster/"+tt.name, func(t *testing.T) {
			_, sess, store := openedSession(t)

			err := sess.ChangeMaster(t.Context(), app.NewMasterPassword([]byte(tt.secret)))

			if !errors.Is(err, tt.want) {
				t.Fatalf("ChangeMaster error = %v, want %v", err, tt.want)
			}
			if tt.want != nil {
				assertSavedWith(t, store)
				return
			}
			assertSavedWith(t, store, tt.secret)
		})
	}
}

func TestChangeMasterToTheCurrentPasswordIsRefusedWithoutSaving(t *testing.T) {
	svc, _, store := seededForUpdate(t)
	current := "current master pw"
	sess, err := svc.Open(t.Context(), app.MasterCredential(app.NewMasterPassword([]byte(current))))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// A separate buffer with the same bytes: equality is by content.
	err = sess.ChangeMaster(t.Context(), app.NewMasterPassword([]byte(current)))

	if !errors.Is(err, app.ErrSameMaster) {
		t.Fatalf("ChangeMaster error = %v, want app.ErrSameMaster", err)
	}
	if want := "new master password is the same as the current one"; err.Error() != want {
		t.Fatalf("error text = %q, want %q", err.Error(), want)
	}
	assertSavedWith(t, store)
}

func TestFailedChangeMasterSaveKeepsTheSessionOnTheOldPassword(t *testing.T) {
	_, sess, store := openedSession(t)
	store.saveErr = app.ErrVaultChanged

	err := sess.ChangeMaster(t.Context(), app.NewMasterPassword([]byte("brand new master")))

	if !errors.Is(err, app.ErrVaultChanged) {
		t.Fatalf("ChangeMaster error = %v, want app.ErrVaultChanged", err)
	}
	if want := "save vault: " + app.ErrVaultChanged.Error(); err.Error() != want {
		t.Fatalf("error text = %q, want %q", err.Error(), want)
	}

	store.saveErr = nil
	if err := sess.Delete(t.Context(), mustName(t, "github")); err != nil {
		t.Fatalf("Delete after the failed ChangeMaster: %v", err)
	}
	assertSavedWith(t, store, "brand new master", currentMaster)
}

func TestServiceChangeMasterOpensThenChangesOnce(t *testing.T) {
	svc, _, store := seededForUpdate(t)

	err := svc.ChangeMaster(t.Context(), app.NewMasterPassword([]byte(currentMaster)),
		app.NewMasterPassword([]byte("brand new master")))

	if err != nil {
		t.Fatalf("Service.ChangeMaster: %v", err)
	}
	if store.loads != 1 {
		t.Fatalf("loads = %d, want 1", store.loads)
	}
	assertSavedWith(t, store, "brand new master")
}

func TestServiceChangeMasterWithAWrongPasswordNeverSaves(t *testing.T) {
	store := &memStore{vault: domain.NewVault(), loadErr: app.ErrUnlock}
	svc := app.NewService(store, fixedClock)

	err := svc.ChangeMaster(t.Context(), app.NewMasterPassword([]byte("wrong master")),
		app.NewMasterPassword([]byte("brand new master")))

	if !errors.Is(err, app.ErrUnlock) {
		t.Fatalf("Service.ChangeMaster error = %v, want app.ErrUnlock", err)
	}
	if store.loads != 1 {
		t.Fatalf("loads = %d, want 1", store.loads)
	}
	assertSavedWith(t, store)
}
