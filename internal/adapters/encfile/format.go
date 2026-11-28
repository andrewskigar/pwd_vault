package encfile

import (
	"bytes"
	"encoding/binary"

	"golang.org/x/crypto/chacha20poly1305"
)

// File format, big-endian (ADR-0002, ADR-0005). Format 1 has a 62-byte header
// and encrypts the payload under the key derived from the master password,
// with the whole header as associated data; it is read, never written.
// Format 2 has a 134-byte header and encrypts the payload under a random
// vault key, which the derived key wraps: the wrap's associated data is
// bytes [0,62), the payload's the whole header.
const (
	magic = "SAVE_PWD"

	formatV1       uint16 = 1
	formatV2       uint16 = 2
	unlockPassword byte   = 1
	kdfArgon2id    byte   = 1
	aeadXChaCha    byte   = 1

	saltSize       = 16
	nonceSize      = chacha20poly1305.NonceSizeX
	keySize        = chacha20poly1305.KeySize
	wrappedKeySize = keySize + chacha20poly1305.Overhead

	offVersion      = 8
	offUnlock       = 10
	offKDF          = 11
	offTime         = 12
	offMemory       = 16
	offThreads      = 20
	offSalt         = 21
	offAEAD         = 37
	offNonce        = 38
	offWrappedKey   = 62
	offPayloadNonce = 110

	headerSizeV1 = 62
	headerSize   = 134

	minFileSizeV1 = headerSizeV1 + chacha20poly1305.Overhead
	minFileSize   = headerSize + chacha20poly1305.Overhead
	maxFileSize   = 64 << 20
)

// Bounds on header params accepted for decryption, so a forged header cannot
// make Load burn unbounded CPU or memory. The memory cap is 256 MiB, four
// times the 64 MiB default, which leaves room to raise DefaultParams later.
const (
	minTime, maxTime           = 1, 16
	minMemoryKiB, maxMemoryKiB = 8, 256 * 1024
	minThreads, maxThreads     = 1, 16
)

// header is a decoded file header. nonce, at offset 38, seals the payload in
// format 1 and the wrapped vault key in format 2; wrappedKey and payloadNonce
// exist only in format 2.
type header struct {
	version      uint16
	params       Params
	salt         [saltSize]byte
	nonce        [nonceSize]byte
	wrappedKey   [wrappedKeySize]byte
	payloadNonce [nonceSize]byte
}

// encode writes h as a format 2 header, whatever version it was decoded
// from: format 1 is never written.
func (h header) encode() []byte {
	b := make([]byte, headerSize)
	copy(b, magic)
	binary.BigEndian.PutUint16(b[offVersion:], formatV2)
	b[offUnlock] = unlockPassword
	b[offKDF] = kdfArgon2id
	binary.BigEndian.PutUint32(b[offTime:], h.params.Time)
	binary.BigEndian.PutUint32(b[offMemory:], h.params.MemoryKiB)
	b[offThreads] = h.params.Threads
	copy(b[offSalt:], h.salt[:])
	b[offAEAD] = aeadXChaCha
	copy(b[offNonce:], h.nonce[:])
	copy(b[offWrappedKey:], h.wrappedKey[:])
	copy(b[offPayloadNonce:], h.payloadNonce[:])
	return b
}

// decodeHeader reports false for anything this version cannot open, before
// any KDF runs; callers turn that into the generic unlock error.
func decodeHeader(b []byte) (header, bool) {
	if len(b) < headerSizeV1 || !bytes.Equal(b[:len(magic)], []byte(magic)) {
		return header{}, false
	}
	h := header{version: binary.BigEndian.Uint16(b[offVersion:])}
	if (h.version != formatV1 && h.version != formatV2) ||
		b[offUnlock] != unlockPassword || b[offKDF] != kdfArgon2id || b[offAEAD] != aeadXChaCha {
		return header{}, false
	}
	h.params = Params{
		Time:      binary.BigEndian.Uint32(b[offTime:]),
		MemoryKiB: binary.BigEndian.Uint32(b[offMemory:]),
		Threads:   b[offThreads],
	}
	if !h.params.withinBounds() {
		return header{}, false
	}
	copy(h.salt[:], b[offSalt:offSalt+saltSize])
	copy(h.nonce[:], b[offNonce:offNonce+nonceSize])
	if h.version == formatV1 {
		return h, true
	}
	if len(b) < headerSize {
		return header{}, false
	}
	copy(h.wrappedKey[:], b[offWrappedKey:offPayloadNonce])
	copy(h.payloadNonce[:], b[offPayloadNonce:headerSize])
	return h, true
}

func (p Params) withinBounds() bool {
	return p.Time >= minTime && p.Time <= maxTime &&
		p.MemoryKiB >= minMemoryKiB && p.MemoryKiB <= maxMemoryKiB &&
		p.Threads >= minThreads && p.Threads <= maxThreads
}
