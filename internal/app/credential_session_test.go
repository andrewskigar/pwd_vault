package app_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// agentKey stands for a vault key handed in from outside the store, as an
// unlock agent would.
func agentKey(t *testing.T) app.VaultKey {
	t.Helper()
	k, err := app.NewVaultKey(bytes.Repeat([]byte{0xA5}, app.VaultKeySize))
	if err != nil {
		t.Fatalf("NewVaultKey: %v", err)
	}
	return k
}

// openers are the two ways to open a session, with how memStore records the
// credential each one loads and saves with.
func openers(t *testing.T) []struct {
	name       string
	credential app.Credential
	recorded   string
} {
	return []struct {
		name       string
		credential app.Credential
		recorded   string
	}{
		{name: "master password", credential: app.MasterCredential(app.NewMasterPassword([]byte(currentMaster))), recorded: currentMaster},
		{name: "vault key", credential: app.KeyCredential(agentKey(t)), recorded: keyCredential},
	}
}

func openedWith(t *testing.T, c app.Credential) (*app.Service, *app.Session, *memStore) {
	t.Helper()
	svc, _, store := seededForUpdate(t)
	sess, err := svc.Open(t.Context(), c)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return svc, sess, store
}

func assertZero(t *testing.T, label string, b []byte) {
	t.Helper()
	if !bytes.Equal(b, make([]byte, len(b))) {
		t.Fatalf("%s = %x, want all zero", label, b)
	}
}

func TestOpenWithEitherCredentialHoldsTheKeyLoadReturned(t *testing.T) {
	for _, o := range openers(t) {
		t.Run(o.name, func(t *testing.T) {
			_, sess, store := openedWith(t, o.credential)

			if got := strings.Join(store.loadedWith, "|"); got != o.recorded {
				t.Fatalf("loaded with %q, want %q", got, o.recorded)
			}
			if !bytes.Equal(sess.VaultKey().Bytes(), store.lastKey()) {
				t.Fatalf("VaultKey() = %x, want the key Load returned, %x", sess.VaultKey().Bytes(), store.lastKey())
			}
		})
	}
}

func TestSessionSavesWithTheCredentialItWasOpenedWith(t *testing.T) {
	bob := "bob"
	mutations := []struct {
		name   string
		mutate func(t *testing.T, sess *app.Session) error
	}{
		{name: "Add", mutate: func(t *testing.T, sess *app.Session) error {
			_, err := sess.Add(t.Context(), draft(t, "gitlab"))
			return err
		}},
		{name: "Update", mutate: func(t *testing.T, sess *app.Session) error {
			_, err := sess.Update(t.Context(), mustName(t, "github"), app.EntryChanges{Username: &bob})
			return err
		}},
		{name: "Delete", mutate: func(t *testing.T, sess *app.Session) error {
			return sess.Delete(t.Context(), mustName(t, "github"))
		}},
	}
	for _, o := range openers(t) {
		for _, m := range mutations {
			t.Run(o.name+"/"+m.name, func(t *testing.T) {
				_, sess, store := openedWith(t, o.credential)

				if err := m.mutate(t, sess); err != nil {
					t.Fatalf("%s: %v", m.name, err)
				}

				assertSavedWith(t, store, o.recorded)
			})
		}
	}
}

func TestChangeMasterOnAKeyOpenedSessionNeedsTheMasterPassword(t *testing.T) {
	_, sess, store := openedWith(t, app.KeyCredential(agentKey(t)))

	err := sess.ChangeMaster(t.Context(), app.NewMasterPassword([]byte("brand new master")))

	if !errors.Is(err, app.ErrMasterRequired) {
		t.Fatalf("ChangeMaster error = %v, want app.ErrMasterRequired", err)
	}
	if want := "changing the master password requires the current master password"; err.Error() != want {
		t.Fatalf("error text = %q, want %q", err.Error(), want)
	}
	if store.saves != 0 || len(store.rekeyedWith) != 0 {
		t.Fatalf("writes = %d (rekeys %q), want none", store.saves, store.rekeyedWith)
	}
}

func TestChangeMasterRekeysOnceAndAdoptsTheNewKeyAndPassword(t *testing.T) {
	_, sess, store := openedSession(t)

	if err := sess.ChangeMaster(t.Context(), app.NewMasterPassword([]byte("brand new master"))); err != nil {
		t.Fatalf("ChangeMaster: %v", err)
	}

	if got := strings.Join(store.rekeyedWith, "|"); got != "brand new master" || store.saveCalls() != 0 {
		t.Fatalf("rekeys %q and %d Save calls, want one Rekey(brand new master) and no Save", store.rekeyedWith, store.saveCalls())
	}
	if len(store.keys) != 2 || !bytes.Equal(sess.VaultKey().Bytes(), store.keys[1]) {
		t.Fatalf("VaultKey() = %x, want the key Rekey returned", sess.VaultKey().Bytes())
	}

	if _, err := sess.Add(t.Context(), draft(t, "gitlab")); err != nil {
		t.Fatalf("Add after ChangeMaster: %v", err)
	}
	if got := store.savedWith[len(store.savedWith)-1]; got != "brand new master" {
		t.Fatalf("Add after ChangeMaster saved with %q, want the new master password", got)
	}
}

func TestFailedRekeyKeepsTheOldKeyAndPassword(t *testing.T) {
	_, sess, store := openedSession(t)
	store.saveErr = app.ErrVaultChanged

	err := sess.ChangeMaster(t.Context(), app.NewMasterPassword([]byte("brand new master")))

	if !errors.Is(err, app.ErrVaultChanged) {
		t.Fatalf("ChangeMaster error = %v, want app.ErrVaultChanged", err)
	}
	if len(store.keys) != 1 || !bytes.Equal(sess.VaultKey().Bytes(), store.keys[0]) {
		t.Fatalf("VaultKey() = %x after the failed Rekey, want the loaded key", sess.VaultKey().Bytes())
	}
	store.saveErr = nil
	if _, err := sess.Add(t.Context(), draft(t, "gitlab")); err != nil {
		t.Fatalf("Add after the failed ChangeMaster: %v", err)
	}
	if got := store.savedWith[len(store.savedWith)-1]; got != currentMaster {
		t.Fatalf("Add after the failed ChangeMaster saved with %q, want the old master password", got)
	}
}

func TestRefusedChangeMasterNeverRekeys(t *testing.T) {
	tests := []struct {
		name string
		next string
		want error
	}{
		{name: "too short", next: "short", want: app.ErrWeakMaster},
		{name: "same as current", next: "current master pw", want: app.ErrSameMaster},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, sess, store := openedWith(t, app.MasterCredential(app.NewMasterPassword([]byte("current master pw"))))

			err := sess.ChangeMaster(t.Context(), app.NewMasterPassword([]byte(tt.next)))

			if !errors.Is(err, tt.want) {
				t.Fatalf("ChangeMaster error = %v, want %v", err, tt.want)
			}
			if store.saves != 0 || len(store.rekeyedWith) != 0 {
				t.Fatalf("writes = %d (rekeys %q), want none", store.saves, store.rekeyedWith)
			}
		})
	}
}

func TestRewriteSavesOnceWithTheSessionCredentialAndKeepsTheEntries(t *testing.T) {
	for _, o := range openers(t) {
		t.Run(o.name, func(t *testing.T) {
			_, sess, store := openedWith(t, o.credential)

			if err := sess.Rewrite(t.Context()); err != nil {
				t.Fatalf("Rewrite: %v", err)
			}

			assertSavedWith(t, store, o.recorded)
			entries := store.vault.Entries()
			if len(entries) != 1 || entries[0].Name().String() != "GitHub" || entries[0].Username() != "alice" ||
				entries[0].Password().Reveal() != "entry pw" {
				t.Fatalf("saved vault = %d entries, want only the unchanged GitHub entry", len(entries))
			}
		})
	}
}

func TestRewriteFailureIsTheWrappedSaveError(t *testing.T) {
	_, sess, store := openedSession(t)
	store.saveErr = app.ErrVaultChanged

	err := sess.Rewrite(t.Context())

	if want := "save vault: " + app.ErrVaultChanged.Error(); !errors.Is(err, app.ErrVaultChanged) || err.Error() != want {
		t.Fatalf("Rewrite error = %v, want %q", err, want)
	}
}

func TestSessionListFiltersAndSortsWithoutTouchingTheStore(t *testing.T) {
	store := &memStore{vault: domain.NewVault()}
	svc := app.NewService(store, fixedClock)
	mp := app.MasterCredential(app.NewMasterPassword([]byte(currentMaster)))
	for _, d := range []app.EntryDraft{withKind(draft(t, "zeta"), domain.KindNote), draft(t, "Alpha"), withKind(draft(t, "beta"), domain.KindCard), draft(t, "Gamma")} {
		if _, err := svc.Add(t.Context(), mp, d); err != nil {
			t.Fatalf("Add %s: %v", d.Name, err)
		}
	}
	sess, err := svc.Open(t.Context(), mp)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	store.reset()
	tests := []struct {
		name   string
		filter app.ListFilter
		want   string
	}{
		{name: "all kinds", filter: app.ListFilter{}, want: "Alpha,beta,Gamma,zeta"},
		{name: "site", filter: app.ListFilter{Kind: domain.KindSite}, want: "Alpha,Gamma"},
		{name: "card", filter: app.ListFilter{Kind: domain.KindCard}, want: "beta"},
		{name: "no matches", filter: app.ListFilter{Kind: domain.KindOther}, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var names []string
			for _, e := range sess.List(tt.filter) {
				names = append(names, e.Name().String())
			}

			if got := strings.Join(names, ","); got != tt.want {
				t.Fatalf("names = %q, want %q", got, tt.want)
			}
		})
	}
	if store.loads != 0 || store.saves != 0 {
		t.Fatalf("loads, writes during Session.List = %d, %d, want 0, 0", store.loads, store.saves)
	}
}

func TestSessionWipeZeroesTheKeyBuffer(t *testing.T) {
	for _, o := range openers(t) {
		t.Run(o.name, func(t *testing.T) {
			_, sess, store := openedWith(t, o.credential)

			sess.Wipe()

			assertZero(t, "the key Load handed out", store.keys[0])
		})
	}
}

func TestOneShotServiceMethodsWipeTheLoadedKey(t *testing.T) {
	bob := "bob"
	tests := []struct {
		name string
		run  func(t *testing.T, svc *app.Service, c app.Credential) error
	}{
		{name: "Add", run: func(t *testing.T, svc *app.Service, c app.Credential) error {
			_, err := svc.Add(t.Context(), c, draft(t, "gitlab"))
			return err
		}},
		{name: "Get", run: func(t *testing.T, svc *app.Service, c app.Credential) error {
			_, err := svc.Get(t.Context(), c, mustName(t, "github"))
			return err
		}},
		{name: "List", run: func(t *testing.T, svc *app.Service, c app.Credential) error {
			_, err := svc.List(t.Context(), c, app.ListFilter{})
			return err
		}},
		{name: "Update", run: func(t *testing.T, svc *app.Service, c app.Credential) error {
			_, err := svc.Update(t.Context(), c, mustName(t, "github"), app.EntryChanges{Username: &bob})
			return err
		}},
		{name: "Delete", run: func(t *testing.T, svc *app.Service, c app.Credential) error {
			return svc.Delete(t.Context(), c, mustName(t, "github"))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, _, store := seededForUpdate(t)

			if err := tt.run(t, svc, app.MasterCredential(app.NewMasterPassword([]byte(currentMaster)))); err != nil {
				t.Fatalf("%s: %v", tt.name, err)
			}

			if len(store.keys) != 1 {
				t.Fatalf("store handed out %d keys, want 1", len(store.keys))
			}
			assertZero(t, "the key Load handed out", store.keys[0])
		})
	}
}
