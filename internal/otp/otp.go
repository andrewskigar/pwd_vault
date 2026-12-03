// Package otp computes time-based one-time passwords (TOTP, RFC 6238) from a
// key the caller has already parsed. It does no I/O and reads no clock: the
// time is passed in.
package otp

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"time"
)

// Algorithm is the HMAC hash a key uses.
type Algorithm int

const (
	SHA1 Algorithm = iota
	SHA256
	SHA512
)

// Defaults of the otpauth format, used by nearly every service.
const (
	DefaultDigits = 6
	DefaultPeriod = 30
)

// ErrInvalidKey wraps every reason a key cannot produce codes.
var ErrInvalidKey = errors.New("invalid one-time password key")

// Key is a TOTP key: the shared secret, the code length (6 to 8 digits), the
// time step in seconds and the hash. The caller owns Secret and wipes it.
type Key struct {
	Secret    []byte
	Digits    int
	Period    int
	Algorithm Algorithm
}

// Validate reports why k cannot produce codes, or nil.
func (k Key) Validate() error {
	switch {
	case len(k.Secret) == 0:
		return fmt.Errorf("%w: the secret is empty", ErrInvalidKey)
	case k.Digits < 6 || k.Digits > 8:
		return fmt.Errorf("%w: digits must be 6 to 8", ErrInvalidKey)
	case k.Period < 1 || k.Period > 3600:
		return fmt.Errorf("%w: the period must be 1 to 3600 seconds", ErrInvalidKey)
	case k.Algorithm != SHA1 && k.Algorithm != SHA256 && k.Algorithm != SHA512:
		return fmt.Errorf("%w: unknown algorithm", ErrInvalidKey)
	}
	return nil
}

// Code returns the code for time t, zero-padded to k.Digits. Times before the
// Unix epoch use step 0.
func (k Key) Code(t time.Time) (string, error) {
	if err := k.Validate(); err != nil {
		return "", err
	}
	step := max(t.Unix(), 0) / int64(k.Period)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(k.newHash(), k.Secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	defer clear(sum)
	// Dynamic truncation (RFC 4226, section 5.3).
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range k.Digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", k.Digits, bin%mod), nil
}

// Remaining is how long the code for t stays valid.
func (k Key) Remaining(t time.Time) time.Duration {
	if k.Period < 1 {
		return 0
	}
	period := time.Duration(k.Period) * time.Second
	into := time.Duration(max(t.UnixNano(), 0)) % period
	return period - into
}

func (k Key) newHash() func() hash.Hash {
	switch k.Algorithm {
	case SHA256:
		return sha256.New
	case SHA512:
		return sha512.New
	}
	return sha1.New
}
