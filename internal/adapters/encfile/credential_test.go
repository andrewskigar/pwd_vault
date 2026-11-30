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

// These tests pin how the store answers credentials that are neither the
// master password nor the vault key it loaded.

func someVaultKey(t *testing.T) app.VaultKey {
	t.Helper()
	k, err := app.NewVaultKey(bytes.Repeat([]byte{0x5A}, app.VaultKeySize))
	if err != nil {
		t.Fatalf("NewVaultKey: %v", err)
	}
	return k
}

func TestLoadWithTheZeroCredentialIsTheUnlockError(t *testing.T) {
	t.Parallel()

	store, spy, _ := spiedVault(t)

	_, _, err := store.Load(t.Context(), app.Credential{})

	if !errors.Is(err, app.ErrUnlock) || len(spy.calls) != 0 {
		t.Fatalf("Load error = %v with %d KDF runs, want app.ErrUnlock and none", err, len(spy.calls))
	}
}

func TestSaveWithAnotherKeyOrNoCredentialWritesNothing(t *testing.T) {
	t.Parallel()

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
	t.Parallel()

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
	t.Parallel()

	path, fields := rekeyVault(t)
	store := New(path, rekeySaveParams)
	v, loadedKey, err := store.Load(t.Context(), app.MasterCredential(rekeyMaster("old master pw")))
	if err != nil {
		t.Fatalf("Load(old): %v", err)
	}

	_, key, err := store.Rekey(t.Context(), rekeyMaster("new master pw"), v)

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
	// The new key re-sealed the secrets: other blobs, the same plaintext.
	gotFields := entries[0].Fields()
	if gotFields.Password == fields.Password || gotFields.Notes == fields.Notes {
		t.Fatal("the secrets were not re-sealed for the new key")
	}
	if openedText(t, fresh, entries[0], domain.FieldPassword) != "entry pw" ||
		openedText(t, fresh, entries[0], domain.FieldNotes) != "2FA on\nsecond line" {
		t.Fatal("the re-sealed secrets do not open to the originals")
	}
	gotFields.Password, gotFields.Notes = fields.Password, fields.Notes
	assertRekeyedFields(t, gotFields, fields)
}

func TestRekeyRefusesAVaultChangedSinceItsLoad(t *testing.T) {
	t.Parallel()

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

	_, _, err = store.Rekey(t.Context(), rekeyMaster("new master pw"), v)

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
