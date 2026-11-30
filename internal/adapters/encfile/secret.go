package encfile

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"

	"save_pwd/internal/domain"
)

// Entry secrets (ADR-0006): each password and each note is sealed on its own
// with XChaCha20-Poly1305 under a key derived for its entry,
// HKDF-SHA256(vault key, info = secretInfo || entry id), with a fresh random
// nonce. The associated data names the format, the field and the entry id,
// so a blob opens only as the secret of the entry and field it was sealed
// for. A blob is nonce || ciphertext || tag. The payload that lists the blobs
// is itself sealed under the vault key, so blobs cannot be dropped, swapped
// or rolled back one at a time either.
const (
	secretInfo    = "save_pwd entry secret v3"
	secretADMagic = "SAVE_PWD3"
	minSecretSize = nonceSize + chacha20poly1305.Overhead
)

// entryKey derives entry id's secret key from vaultKey; the caller wipes it.
func entryKey(vaultKey []byte, id domain.EntryID) ([]byte, error) {
	return hkdf.Key(sha256.New, vaultKey, nil, secretInfo+string(id[:]), keySize)
}

func secretAD(id domain.EntryID, field domain.SecretField) []byte {
	ad := append([]byte(secretADMagic), byte(field))
	return append(ad, id[:]...)
}

// sealSecret seals plain as the field secret of entry id.
func sealSecret(vaultKey []byte, id domain.EntryID, field domain.SecretField, plain []byte) ([]byte, error) {
	k, err := entryKey(vaultKey, id)
	if err != nil {
		return nil, fmt.Errorf("derive entry key: %w", err)
	}
	defer clear(k)
	aead, err := chacha20poly1305.NewX(k)
	if err != nil {
		return nil, fmt.Errorf("init cipher: %w", err)
	}
	blob := make([]byte, nonceSize, nonceSize+len(plain)+chacha20poly1305.Overhead)
	if _, err := rand.Read(blob); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return aead.Seal(blob, blob[:nonceSize], plain, secretAD(id, field)), nil
}

// openSecret opens a blob sealSecret made, into a new buffer; false for any
// other key, entry, field or a tampered blob.
func openSecret(vaultKey []byte, id domain.EntryID, field domain.SecretField, blob []byte) ([]byte, bool) {
	if len(blob) < minSecretSize {
		return nil, false
	}
	k, err := entryKey(vaultKey, id)
	if err != nil {
		return nil, false
	}
	defer clear(k)
	aead, err := chacha20poly1305.NewX(k)
	if err != nil {
		return nil, false
	}
	plain, err := aead.Open(nil, blob[:nonceSize], blob[nonceSize:], secretAD(id, field))
	if err != nil {
		return nil, false
	}
	return plain, true
}
