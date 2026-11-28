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

// A v1 file has no vault key: its entries are encrypted under the key derived
// from the master password. These tests pin how the store answers the new
// port on that format.

func someVaultKey(t *testing.T) app.VaultKey {
	t.Helper()
	k, err := app.NewVaultKey(bytes.Repeat([]byte{0x5A}, app.VaultKeySize))
	if err != nil {
		t.Fatalf("NewVaultKey: %v", err)
	}
	return k
}

func TestLoadWithAVaultKeyRefusesAV1FileWithoutRunningTheKDF(t *testing.T) {
	store, spy, _ := spiedVault(t)

	_, _, err := store.Load(t.Context(), app.KeyCredential(someVaultKey(t)))

	if !errors.Is(err, app.ErrUnlock) {
		t.Fatalf("Load error = %v, want app.ErrUnlock", err)
	}
	if len(spy.calls) != 0 {
		t.Fatalf("KDF ran %d times, want none", len(spy.calls))
	}
}

func TestLoadWithTheZeroCredentialIsTheUnlockError(t *testing.T) {
	store, spy, _ := spiedVault(t)

	_, _, err := store.Load(t.Context(), app.Credential{})

	if !errors.Is(err, app.ErrUnlock) || len(spy.calls) != 0 {
		t.Fatalf("Load error = %v with %d KDF runs, want app.ErrUnlock and none", err, len(spy.calls))
	}
}

func TestSaveWithoutAMasterPasswordWritesNothing(t *testing.T) {
	tests := []struct {
		name       string
		credential func(t *testing.T) app.Credential
		loadFirst  bool
	}{
		{name: "vault key, never loaded", credential: func(t *testing.T) app.Credential { return app.KeyCredential(someVaultKey(t)) }},
		{name: "vault key after a Load", credential: func(t *testing.T) app.Credential { return app.KeyCredential(someVaultKey(t)) }, loadFirst: true},
		{name: "zero credential", credential: func(*testing.T) app.Credential { return app.Credential{} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, spy, original := spiedVault(t)
			if tt.loadFirst {
				store.derive = deriveKey
				mustLoad(t, store)
				store.derive = spy.derive
			}

			err := store.Save(t.Context(), tt.credential(t), oneEntryVault(t))

			if !errors.Is(err, app.ErrUnlock) {
				t.Fatalf("Save error = %v, want app.ErrUnlock", err)
			}
			if len(spy.calls) != 0 {
				t.Fatalf("KDF ran %d times, want none", len(spy.calls))
			}
			if !bytes.Equal(mustRead(t, store.path), original) {
				t.Fatal("the vault file changed")
			}
			assertNoTemp(t, filepath.Dir(store.path))
		})
	}
}

func TestLoadWithTheMasterPasswordReturnsAThirtyTwoByteKey(t *testing.T) {
	path, _ := rekeyVault(t)

	_, key, err := New(path, rekeyCreateParams).Load(t.Context(), app.MasterCredential(rekeyMaster("old master pw")))

	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(key.Bytes()) != app.VaultKeySize {
		t.Fatalf("key is %d bytes, want %d", len(key.Bytes()), app.VaultKeySize)
	}
}

func TestRekeyWritesAVaultOnlyTheNewPasswordOpens(t *testing.T) {
	path, fields := rekeyVault(t)
	store := New(path, rekeySaveParams)
	v, loadedKey, err := store.Load(t.Context(), app.MasterCredential(rekeyMaster("old master pw")))
	if err != nil {
		t.Fatalf("Load(old): %v", err)
	}

	key, err := store.Rekey(t.Context(), rekeyMaster("new master pw"), v)

	if err != nil {
		t.Fatalf("Rekey: %v", err)
	}
	if len(key.Bytes()) != app.VaultKeySize {
		t.Fatalf("Rekey returned a %d-byte key, want %d", len(key.Bytes()), app.VaultKeySize)
	}
	if !bytes.Equal(loadedKey.Bytes(), make([]byte, app.VaultKeySize)) {
		t.Fatal("the key Load returned was not wiped by Rekey")
	}
	if h := rekeyHeader(t, mustRead(t, path)); h.params != rekeySaveParams {
		t.Fatalf("rekeyed header params = %+v, want the store's %+v", h.params, rekeySaveParams)
	}
	fresh := New(path, rekeyCreateParams)
	if _, _, err := fresh.Load(t.Context(), app.MasterCredential(rekeyMaster("old master pw"))); !errors.Is(err, app.ErrUnlock) {
		t.Fatalf("Load(old) after Rekey error = %v, want app.ErrUnlock", err)
	}
	got, _, err := fresh.Load(t.Context(), app.MasterCredential(rekeyMaster("new master pw")))
	if err != nil {
		t.Fatalf("Load(new) after Rekey: %v", err)
	}
	entries := got.Entries()
	if len(entries) != 1 {
		t.Fatalf("Load(new) returned %d entries, want 1", len(entries))
	}
	assertRekeyedFields(t, entries[0].Fields(), fields)
}

func TestRekeyRefusesAVaultChangedSinceItsLoad(t *testing.T) {
	path, _ := rekeyVault(t)
	store := New(path, rekeyCreateParams)
	v, loadedKey, err := store.Load(t.Context(), app.MasterCredential(rekeyMaster("old master pw")))
	if err != nil {
		t.Fatalf("Load(old): %v", err)
	}
	other := New(path, rekeyCreateParams)
	if _, _, err := other.Load(t.Context(), app.MasterCredential(rekeyMaster("old master pw"))); err != nil {
		t.Fatalf("other Load: %v", err)
	}
	if err := other.Save(t.Context(), app.MasterCredential(rekeyMaster("old master pw")), domain.NewVault()); err != nil {
		t.Fatalf("other Save: %v", err)
	}
	changed, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	_, err = store.Rekey(t.Context(), rekeyMaster("new master pw"), v)

	if !errors.Is(err, app.ErrVaultChanged) {
		t.Fatalf("Rekey error = %v, want app.ErrVaultChanged", err)
	}
	if !bytes.Equal(mustRead(t, path), changed) {
		t.Fatal("the vault file changed after a refused Rekey")
	}
	if bytes.Equal(loadedKey.Bytes(), make([]byte, app.VaultKeySize)) {
		t.Fatal("a refused Rekey wiped the loaded key")
	}
}
