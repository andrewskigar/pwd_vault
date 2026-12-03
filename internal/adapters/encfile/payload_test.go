package encfile

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// validDTO is an entry the decoder accepts; each case below breaks one field.
func validDTO() map[string]any {
	blob := base64.StdEncoding.EncodeToString(make([]byte, minSecretSize))
	return map[string]any{
		"id": "0123456789abcdef0123456789abcdef", "name": "mail", "kind": "site",
		"username": "me", "url": "https://mail.example", "password": blob, "notes": blob,
		"created_at": "2026-01-02T03:04:05Z", "updated_at": "2026-01-02T03:04:05Z", "expires_on": "2027-01-31",
	}
}

func payloadOf(t *testing.T, entries ...map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"entries": entries})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func dtoWith(key string, value any) map[string]any {
	d := validDTO()
	d[key] = value
	return d
}

// The payload is authenticated, so only a buggy writer could produce these;
// still, Load must refuse the whole vault rather than open part of it or
// carry an invalid entry into the domain.
func TestDecodeVaultRefusesAnyInvalidEntry(t *testing.T) {
	t.Parallel()

	if v, ok := decodeVault(payloadOf(t, validDTO())); !ok || v.Len() != 1 {
		t.Fatalf("the valid entry did not decode (ok %v, %d entries)", ok, v.Len())
	}

	short := base64.StdEncoding.EncodeToString(make([]byte, minSecretSize-1))
	other := dtoWith("name", "other")
	other["id"] = "fedcba9876543210fedcba9876543210"
	tests := []struct {
		name    string
		payload []byte
	}{
		{"not JSON", []byte(`{"entries":[`)},
		{"a malformed id", payloadOf(t, dtoWith("id", "not-hex"))},
		{"an empty name", payloadOf(t, dtoWith("name", ""))},
		{"a name too long", payloadOf(t, dtoWith("name", strings.Repeat("n", 129)))},
		{"an unknown kind", payloadOf(t, dtoWith("kind", "wallet"))},
		{"a password that is not base64", payloadOf(t, dtoWith("password", "%%%"))},
		{"a password blob too short to hold a nonce and tag", payloadOf(t, dtoWith("password", short))},
		{"a missing password", payloadOf(t, dtoWith("password", ""))},
		{"notes that are not base64", payloadOf(t, dtoWith("notes", "%%%"))},
		{"a notes blob too short", payloadOf(t, dtoWith("notes", short))},
		{"an impossible expiry", payloadOf(t, dtoWith("expires_on", "2027-02-30"))},
		{"a username too long", payloadOf(t, dtoWith("username", strings.Repeat("u", 300)))},
		{"two entries with one id", payloadOf(t, validDTO(), dtoWith("name", "other"))},
		{"two entries whose names fold together", payloadOf(t, validDTO(), func() map[string]any {
			d := dtoWith("name", "MAIL")
			d["id"] = "fedcba9876543210fedcba9876543210"
			return d
		}())},
		{"a valid entry before an invalid one", payloadOf(t, other, dtoWith("kind", "wallet"))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if v, ok := decodeVault(tt.payload); ok {
				t.Fatalf("decodeVault accepted it with %d entries", v.Len())
			}
		})
	}
}

func TestDecodeVaultWipesThePlaintext(t *testing.T) {
	t.Parallel()

	for _, plain := range [][]byte{payloadOf(t, validDTO()), payloadOf(t, dtoWith("kind", "wallet"))} {
		decodeVault(plain)
		for i, b := range plain {
			if b != 0 {
				t.Fatalf("byte %d of the decoded plaintext is %q, want it wiped", i, b)
			}
		}
	}
}
