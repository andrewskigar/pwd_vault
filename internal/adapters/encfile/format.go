package encfile

import (
	"bytes"
	"encoding/binary"

	"golang.org/x/crypto/chacha20poly1305"
)

// File format, big-endian (ADR-0002, ADR-0005): a 134-byte header, then the
// payload encrypted under a random vault key, which a key derived from the
// master password wraps. The wrap's associated data is bytes [0,62) of the
// header, the payload's the whole header. This is the only format: a file
// with any other version is the uniform unlock error.
const (
	magic = "NOOK_VLT"

	formatVersion  uint16 = 1
	unlockPassword byte   = 1
	// unlockPasswordKeyFile: the wrapping key also needs a key file's
	// digest (ADR-0011).
	unlockPasswordKeyFile byte = 2
	kdfArgon2id           byte = 1
	aeadXChaCha           byte = 1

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

	headerSize  = 134
	minFileSize = headerSize + chacha20poly1305.Overhead
	maxFileSize = 64 << 20
)

// Bounds on header params accepted for decryption, so a forged header cannot
// make Load burn unbounded CPU or memory. The memory cap is 256 MiB, four
// times the 64 MiB default, which leaves room to raise DefaultParams later.
const (
	minTime, maxTime           = 1, 16
	minMemoryKiB, maxMemoryKiB = 8, 256 * 1024
	minThreads, maxThreads     = 1, 16
)

// header is a decoded file header. nonce, at offset 38, seals the wrapped
// vault key; payloadNonce seals the payload.
type header struct {
	params Params
	// keyFile records unlockPasswordKeyFile: the wrapping key mixes in the
	// digest of a key file.
	keyFile      bool
	salt         [saltSize]byte
	nonce        [nonceSize]byte
	wrappedKey   [wrappedKeySize]byte
	payloadNonce [nonceSize]byte
}

// encode writes h as a header.
func (h header) encode() []byte {
	b := make([]byte, headerSize)
	copy(b, magic)
	binary.BigEndian.PutUint16(b[offVersion:], formatVersion)
	b[offUnlock] = unlockPassword
	if h.keyFile {
		b[offUnlock] = unlockPasswordKeyFile
	}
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
	if len(b) < headerSize || !bytes.Equal(b[:len(magic)], []byte(magic)) {
		return header{}, false
	}
	if binary.BigEndian.Uint16(b[offVersion:]) != formatVersion ||
		(b[offUnlock] != unlockPassword && b[offUnlock] != unlockPasswordKeyFile) ||
		b[offKDF] != kdfArgon2id || b[offAEAD] != aeadXChaCha {
		return header{}, false
	}
	h := header{keyFile: b[offUnlock] == unlockPasswordKeyFile, params: Params{
		Time:      binary.BigEndian.Uint32(b[offTime:]),
		MemoryKiB: binary.BigEndian.Uint32(b[offMemory:]),
		Threads:   b[offThreads],
	}}
	if !h.params.withinBounds() {
		return header{}, false
	}
	copy(h.salt[:], b[offSalt:offSalt+saltSize])
	copy(h.nonce[:], b[offNonce:offNonce+nonceSize])
	copy(h.wrappedKey[:], b[offWrappedKey:offPayloadNonce])
	copy(h.payloadNonce[:], b[offPayloadNonce:headerSize])
	return h, true
}

func (p Params) withinBounds() bool {
	return p.Time >= minTime && p.Time <= maxTime &&
		p.MemoryKiB >= minMemoryKiB && p.MemoryKiB <= maxMemoryKiB &&
		p.Threads >= minThreads && p.Threads <= maxThreads
}
