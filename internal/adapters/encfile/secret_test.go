package encfile

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/argon2"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

func TestASecretOpensOnlyForItsEntryAndField(t *testing.T) {
	t.Parallel()

	store := createWithEntries(t, filepath.Join(t.TempDir(), "v.db"), cheapCost, firstPassword())
	if _, _, err := store.Load(t.Context(), app.MasterCredential(firstPassword())); err != nil {
		t.Fatal(err)
	}
	id := domain.NewEntryID()
	pw, _ := domain.NewPassword([]byte("hunter2"))
	sealed, err := store.Seal(id, domain.FieldPassword, pw)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if bytes.Contains(sealed.Bytes(), []byte("hunter2")) {
		t.Fatal("the sealed blob holds the plaintext")
	}

	got, err := store.Open(id, domain.FieldPassword, sealed)
	if err != nil || string(got.Bytes()) != "hunter2" {
		t.Fatalf("Open = %q, %v", got.Bytes(), err)
	}
	flipped := sealed.Bytes()
	flipped[len(flipped)-1] ^= 1
	refusals := map[string]func() error{
		"as notes": func() error { _, err := store.Open(id, domain.FieldNotes, sealed); return err },
		"for another entry": func() error {
			_, err := store.Open(domain.NewEntryID(), domain.FieldPassword, sealed)
			return err
		},
		"tampered": func() error { _, err := store.Open(id, domain.FieldPassword, domain.NewSealed(flipped)); return err },
		"too short": func() error {
			_, err := store.Open(id, domain.FieldPassword, domain.NewSealed([]byte("x")))
			return err
		},
	}
	for name, open := range refusals {
		if err := open(); !errors.Is(err, app.ErrUnlock) {
			t.Errorf("Open %s = %v, want ErrUnlock", name, err)
		}
	}
}

func TestSealAndOpenNeedALoadedKey(t *testing.T) {
	t.Parallel()

	never := New(filepath.Join(t.TempDir(), "v.db"), cheapCost)
	pw, _ := domain.NewPassword([]byte("pw"))
	if _, err := never.Seal(domain.NewEntryID(), domain.FieldPassword, pw); !errors.Is(err, app.ErrUnlock) {
		t.Fatalf("Seal before Load = %v, want ErrUnlock", err)
	}

	path := filepath.Join(t.TempDir(), "w.db")
	store := createWithEntries(t, path, cheapCost, firstPassword(), entrySpec{"github", "pw", ""})
	v, key, err := store.Load(t.Context(), app.MasterCredential(firstPassword()))
	if err != nil {
		t.Fatal(err)
	}
	github, _ := v.Get(mustName(t, "github"))
	key.Wipe()
	if _, err := store.Open(github.ID(), domain.FieldPassword, github.Password()); !errors.Is(err, app.ErrUnlock) {
		t.Fatalf("Open after the key was wiped = %v, want ErrUnlock", err)
	}
}

// The payload, once decrypted, lists entries and sealed blobs only: no
// command that opens the vault puts a plaintext password or note in memory
// unless it opens that one secret.
func TestThePayloadHoldsNoPlaintextSecret(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "v.db")
	createWithEntries(t, path, cheapCost, firstPassword(), entrySpec{"github", "pw-unique-7f3a", "notes-unique-91c2"})

	raw := mustRead(t, path)
	wrapping := argon2.IDKey([]byte("first password"), raw[offSalt:offSalt+saltSize], cheapCost.Time, cheapCost.MemoryKiB, cheapCost.Threads, keySize)
	vaultKey := openSealedForTest(t, wrapping, raw[offNonce:offWrappedKey], raw[offWrappedKey:offPayloadNonce], raw[:offWrappedKey])
	plain := openSealedForTest(t, vaultKey, raw[offPayloadNonce:headerSize], raw[headerSize:], raw[:headerSize])

	if !bytes.Contains(plain, []byte(`"name":"github"`)) {
		t.Fatalf("payload = %s, want the entry listed", plain)
	}
	for _, secret := range []string{"pw-unique-7f3a", "notes-unique-91c2"} {
		if bytes.Contains(plain, []byte(secret)) {
			t.Fatalf("the decrypted payload holds %q in plain text", secret)
		}
	}
}

func mustName(t *testing.T, s string) domain.Name {
	t.Helper()
	n, err := domain.NewName(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
