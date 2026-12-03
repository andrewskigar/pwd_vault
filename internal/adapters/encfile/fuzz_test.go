package encfile

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// The fuzz targets below cover the bytes Load trusts least: a vault file that
// anyone who can write the vault directory controls. Their seed corpora run
// with every go test; `go test -fuzz=FuzzX ./internal/adapters/encfile`
// explores further.

// fuzzKey is the fixed vault key the fuzz targets seal and open with.
var fuzzKey = bytes.Repeat([]byte{0x5a}, keySize)

// fuzzParams are the cheapest params decodeHeader accepts.
var fuzzParams = Params{Time: minTime, MemoryKiB: minMemoryKiB, Threads: minThreads}

// fuzzStore is a store whose KDF never runs Argon2 and fails the test if a
// header with out-of-bounds params ever reaches it: decodeHeader is the only
// guard between a forged file and an unbounded Argon2 allocation. The path is
// never touched: the targets call open, which works on bytes in memory.
func fuzzStore(t *testing.T) *Store {
	s := New("fuzz-vault-never-written.db", fuzzParams)
	s.derive = func(mp app.MasterPassword, h header) []byte {
		if !h.params.withinBounds() {
			t.Fatalf("KDF reached with out-of-bounds params %+v", h.params)
		}
		sum := sha256.Sum256(append(append([]byte{}, mp.Bytes()...), h.salt[:]...))
		return sum[:]
	}
	return s
}

// sealForFuzz builds a well-formed vault file whose payload is plain,
// sealed under fuzzKey. The wrapped key is left zero: opening with the vault
// key never looks at it.
func sealForFuzz(plain []byte) []byte {
	h := header{params: fuzzParams}
	hdr := h.encode()
	aead, err := chacha20poly1305.NewX(fuzzKey)
	if err != nil {
		panic(err)
	}
	return append(hdr, aead.Seal(nil, h.payloadNonce[:], plain, hdr)...)
}

// FuzzOpen feeds arbitrary file bytes to Load's decryption step under both
// credentials. It must never panic, must refuse out-of-bounds params before
// the KDF, and can only succeed on a file whose header round-trips.
func FuzzOpen(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte(magic))
	f.Add(sealForFuzz([]byte(`{"entries":[]}`)))
	// A version 1 header, a format this save_pwd no longer opens.
	v1 := make([]byte, minFileSize)
	copy(v1, magic)
	v1[offVersion+1] = 1
	f.Add(v1)
	big := sealForFuzz([]byte(`{"entries":[]}`))
	big[offMemory] = 0xff // memory far above the cap
	f.Add(big)

	f.Fuzz(func(t *testing.T, raw []byte) {
		s := fuzzStore(t)
		key, err := app.NewVaultKey(bytes.Clone(fuzzKey))
		if err != nil {
			t.Fatal(err)
		}
		creds := []app.Credential{
			app.KeyCredential(key),
			app.MasterCredential(app.NewMasterPassword([]byte("fuzz master"))),
			app.MasterCredential(app.NewMasterPassword([]byte("fuzz master")).WithKeyFile(bytes.Repeat([]byte{7}, 32))),
			{},
		}
		for _, c := range creds {
			o, ok := s.open(c, raw)
			if !ok {
				if o.plain != nil || o.key != nil {
					t.Fatalf("failed open returned plaintext or a key")
				}
				continue
			}
			h, hok := decodeHeader(raw)
			if !hok {
				t.Fatalf("open succeeded on a header decodeHeader rejects")
			}
			if !bytes.Equal(h.encode(), raw[:headerSize]) {
				t.Fatalf("open succeeded on a header that does not round-trip")
			}
			_, _ = decodeVault(o.plain)
		}
	})
}

// FuzzTamperedFileIsRefused seals plain into a valid file and flips one bit
// anywhere in it: the whole header is the payload's associated data, so
// every single-bit change, header or ciphertext, must fail to open.
func FuzzTamperedFileIsRefused(f *testing.F) {
	f.Add([]byte(`{"entries":[]}`), uint32(0), byte(1))
	f.Add([]byte(`{"entries":[]}`), uint32(offPayloadNonce), byte(0x80))
	f.Add([]byte("x"), uint32(headerSize+3), byte(4))

	f.Fuzz(func(t *testing.T, plain []byte, pos uint32, bit byte) {
		raw := sealForFuzz(plain)
		s := fuzzStore(t)
		key, err := app.NewVaultKey(bytes.Clone(fuzzKey))
		if err != nil {
			t.Fatal(err)
		}
		o, ok := s.open(app.KeyCredential(key), raw)
		if !ok || !bytes.Equal(o.plain, plain) {
			t.Fatalf("an untouched file did not open to its plaintext")
		}
		mask := byte(1) << (bit % 8)
		i := int(pos % uint32(len(raw)))
		raw[i] ^= mask
		if _, ok := s.open(app.KeyCredential(key), raw); ok {
			t.Fatalf("flipping bit %#x of byte %d still opened", mask, i)
		}
	})
}

// FuzzDecodeVault feeds arbitrary plaintext to the payload decoder. Whatever
// it accepts must be a vault the store can save again, and saving is
// idempotent: the second encode equals the first. Otherwise a vault could
// open but never be changed, or drift on every save.
func FuzzDecodeVault(f *testing.F) {
	f.Add([]byte(`{"entries":[]}`))
	f.Add([]byte(`{"entries":[{"id":"0123456789abcdef0123456789abcdef","name":" Mail ","kind":"site","username":"me","password":"QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB",` +
		`"url":"https://x","notes":"QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB","created_at":"2026-01-02T03:04:05Z",` +
		`"updated_at":"2026-01-02T03:04:05Z","expires_on":"2027-01-31"}]}`))
	f.Add([]byte(`{"entries":[{"id":"00000000000000000000000000000001","name":"a","kind":"card","password":"QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB",` +
		`"created_at":"9999-12-31T23:00:00-05:00","updated_at":"9999-12-31T23:00:00-05:00"}]}`))
	f.Add([]byte(`{"entries":[{"id":"00000000000000000000000000000002","name":"a","kind":"note","password":"QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB",` +
		`"created_at":"0000-01-01T00:30:00+01:00","updated_at":"0000-01-01T00:30:00+01:00"}]}`))

	f.Fuzz(func(t *testing.T, plain []byte) {
		v, ok := decodeVault(bytes.Clone(plain))
		if !ok {
			return
		}
		first, err := json.Marshal(toPayload(v))
		if err != nil {
			t.Fatalf("a vault Load accepts cannot be saved: %v", err)
		}
		again, ok := decodeVault(bytes.Clone(first))
		if !ok {
			t.Fatalf("the store cannot load what it just encoded: %s", first)
		}
		if again.Len() != v.Len() {
			t.Fatalf("re-decoding changed the entry count from %d to %d", v.Len(), again.Len())
		}
		second, err := json.Marshal(toPayload(again))
		if err != nil {
			t.Fatalf("second encode failed: %v", err)
		}
		if !bytes.Equal(first, second) {
			t.Fatalf("save is not idempotent:\nfirst  %s\nsecond %s", first, second)
		}
	})
}

// FuzzOpenSecret feeds arbitrary blobs to the per-entry secret opener, and
// flips one bit of a real blob: nothing but an untouched blob made for that
// key, entry and field may open, and nothing may panic.
func FuzzOpenSecret(f *testing.F) {
	id := domain.EntryID{1, 2, 3}
	sealed, err := sealSecret(fuzzKey, id, domain.FieldPassword, []byte("hunter2"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte{}, uint16(0), byte(0))
	f.Add(sealed, uint16(0), byte(1))
	f.Add(sealed, uint16(len(sealed)-1), byte(0x80))

	f.Fuzz(func(t *testing.T, blob []byte, pos uint16, bit byte) {
		plain, ok := openSecret(fuzzKey, id, domain.FieldPassword, blob)
		if ok && !bytes.Equal(blob, sealed) {
			// Only a real seal opens; a forged blob passing would be a forgery.
			if _, again := openSecret(fuzzKey, domain.EntryID{9}, domain.FieldPassword, blob); again {
				t.Fatalf("a blob opened for two entries")
			}
		}
		if !ok && plain != nil {
			t.Fatal("a failed open returned plaintext")
		}
		if len(sealed) == 0 {
			return
		}
		tampered := bytes.Clone(sealed)
		tampered[int(pos)%len(tampered)] ^= byte(1) << (bit % 8)
		if _, ok := openSecret(fuzzKey, id, domain.FieldPassword, tampered); ok {
			t.Fatalf("flipping a bit of a real blob still opened")
		}
		if _, ok := openSecret(fuzzKey, id, domain.FieldNotes, sealed); ok {
			t.Fatal("a password blob opened as notes")
		}
	})
}
