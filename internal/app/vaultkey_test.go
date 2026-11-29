package app_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"save_pwd/internal/app"
)

func TestNewVaultKeyTakesOwnershipSoWipeZeroesTheCallersSlice(t *testing.T) {
	t.Parallel()

	src := bytes.Repeat([]byte{0xAB}, 32)

	k, err := app.NewVaultKey(src)
	if err != nil {
		t.Fatalf("NewVaultKey(32 bytes): %v", err)
	}
	if !bytes.Equal(k.Bytes(), bytes.Repeat([]byte{0xAB}, 32)) {
		t.Fatalf("Bytes() = %x, want the source bytes", k.Bytes())
	}

	k.Wipe()

	if !bytes.Equal(src, make([]byte, 32)) {
		t.Fatalf("source buffer = %x after Wipe, want all zero", src)
	}
}

func TestNewVaultKeyAcceptsOnlyThirtyTwoBytes(t *testing.T) {
	t.Parallel()

	for _, size := range []int{0, 31, 33} {
		t.Run(fmt.Sprintf("%d bytes", size), func(t *testing.T) {
			_, err := app.NewVaultKey(make([]byte, size))

			if !errors.Is(err, app.ErrInvalidVaultKey) {
				t.Fatalf("NewVaultKey(%d bytes) error = %v, want app.ErrInvalidVaultKey", size, err)
			}
		})
	}
	if _, err := app.NewVaultKey(make([]byte, 32)); err != nil {
		t.Fatalf("NewVaultKey(32 bytes): %v", err)
	}
}

func TestVaultKeysAndCredentialsAreMasked(t *testing.T) {
	t.Parallel()

	keyBytes := bytes.Repeat([]byte("k3y!"), 8)
	key, err := app.NewVaultKey(bytes.Clone(keyBytes))
	if err != nil {
		t.Fatalf("NewVaultKey: %v", err)
	}
	master := "hunter2-secret"
	tests := []struct {
		name     string
		value    any
		secret   []byte
		goString string
	}{
		{name: "VaultKey", value: key, secret: keyBytes, goString: "app.VaultKey(********)"},
		{name: "KeyCredential", value: app.KeyCredential(key), secret: keyBytes, goString: "app.Credential(********)"},
		{name: "MasterCredential", value: app.MasterCredential(app.NewMasterPassword([]byte(master))),
			secret: []byte(master), goString: "app.Credential(********)"},
	}
	for _, tt := range tests {
		for _, verb := range []string{"%v", "%+v", "%s", "%#v"} {
			t.Run(tt.name+"/"+verb, func(t *testing.T) {
				got := fmt.Sprintf(verb, tt.value)

				for _, leak := range []string{string(tt.secret), hex.EncodeToString(tt.secret), fmt.Sprint(tt.secret[0])} {
					if strings.Contains(got, leak) {
						t.Fatalf("%s = %q leaks %q", verb, got, leak)
					}
				}
				if !strings.Contains(got, "********") {
					t.Fatalf("%s = %q, want it to contain ********", verb, got)
				}
				if verb == "%#v" && got != tt.goString {
					t.Fatalf("%%#v = %q, want %q", got, tt.goString)
				}
			})
		}
	}
}

func TestCredentialReportsOnlyItsOwnKind(t *testing.T) {
	t.Parallel()

	key, err := app.NewVaultKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatalf("NewVaultKey: %v", err)
	}
	tests := []struct {
		name       string
		credential app.Credential
		wantMaster string
		wantKey    bool
	}{
		{name: "master", credential: app.MasterCredential(app.NewMasterPassword([]byte("master pw"))), wantMaster: "master pw"},
		{name: "key", credential: app.KeyCredential(key), wantKey: true},
		{name: "zero", credential: app.Credential{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mp, masterOK := tt.credential.Master()
			k, keyOK := tt.credential.Key()

			if masterOK != (tt.wantMaster != "") || string(mp.Bytes()) != tt.wantMaster {
				t.Errorf("Master() = %q, %v, want %q, %v", mp.Bytes(), masterOK, tt.wantMaster, tt.wantMaster != "")
			}
			if keyOK != tt.wantKey {
				t.Errorf("Key() ok = %v, want %v", keyOK, tt.wantKey)
			}
			if tt.wantKey && !bytes.Equal(k.Bytes(), bytes.Repeat([]byte{7}, 32)) {
				t.Errorf("Key() = %x, want the wrapped key", k.Bytes())
			}
		})
	}
}
