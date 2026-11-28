package encfile

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"save_pwd/internal/app"
)

// writeV1Vault writes pl to path exactly as the base-commit code wrote format
// 1: a 62-byte header that is the whole AEAD associated data, and the payload
// encrypted directly under Argon2id of the master password. Production code
// keeps no format 1 writer; this one exists to prove such files still open.
func writeV1Vault(t *testing.T, path string, mp app.MasterPassword, p Params, pl payload) []byte {
	t.Helper()
	hdr := make([]byte, 62)
	copy(hdr, "SAVE_PWD")
	binary.BigEndian.PutUint16(hdr[8:], 1)
	hdr[10], hdr[11] = 1, 1
	binary.BigEndian.PutUint32(hdr[12:], p.Time)
	binary.BigEndian.PutUint32(hdr[16:], p.MemoryKiB)
	hdr[20] = p.Threads
	if _, err := rand.Read(hdr[21:37]); err != nil {
		t.Fatalf("salt: %v", err)
	}
	hdr[37] = 1
	if _, err := rand.Read(hdr[38:62]); err != nil {
		t.Fatalf("nonce: %v", err)
	}
	key := argon2.IDKey(mp.Bytes(), hdr[21:37], p.Time, p.MemoryKiB, p.Threads, chacha20poly1305.KeySize)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatalf("NewX: %v", err)
	}
	plain, err := json.Marshal(pl)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	raw := append(hdr, aead.Seal(nil, hdr[38:62], plain, hdr)...)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return raw
}

// v1Vault writes a format 1 vault holding oneEntryVault under "first
// password" with the cheap params and returns a store on it and its bytes.
func v1Vault(t *testing.T) (*Store, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "v.db")
	raw := writeV1Vault(t, path, firstPassword(), cheapCost, toPayload(oneEntryVault(t)))
	return New(path, cheapCost), raw
}
