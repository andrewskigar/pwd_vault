// Package totp finds a time-based one-time password secret in an entry's
// notes, where users and import keep it, and turns it into the current code.
package totp

import (
	"bytes"
	"encoding/base32"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"nook/internal/otp"
)

// ErrNoSecret means the notes hold no one-time password secret.
var ErrNoSecret = errors.New("no TOTP secret in the notes")

// findKey looks through notes, line by line, for a one-time password secret:
// an otpauth://totp/ URI on its own line, or a line "TOTP: <URI or base32
// secret>" (any case), which is how import keeps them. The first such line
// wins. ErrNoSecret when there is none; a found but unusable secret is an
// error naming why. The caller wipes the returned key's Secret.
func findKey(notes []byte) (otp.Key, error) {
	for line := range bytes.Lines(notes) {
		line = bytes.TrimSpace(line)
		if hasPrefixFold(line, "otpauth://") {
			return parseOTPAuth(string(line))
		}
		if hasPrefixFold(line, "totp:") {
			value := bytes.TrimSpace(line[len("totp:"):])
			if hasPrefixFold(value, "otpauth://") {
				return parseOTPAuth(string(value))
			}
			secret, err := decodeBase32(string(value))
			if err != nil {
				return otp.Key{}, err
			}
			return otp.Key{Secret: secret, Digits: otp.DefaultDigits, Period: otp.DefaultPeriod}, nil
		}
	}
	return otp.Key{}, ErrNoSecret
}

func hasPrefixFold(b []byte, prefix string) bool {
	return len(b) >= len(prefix) && strings.EqualFold(string(b[:len(prefix)]), prefix)
}

// parseOTPAuth reads an otpauth://totp/ URI: secret (base32, required),
// digits, period and algorithm, with the format's defaults. HOTP (counter)
// keys are refused: a counter would have to be stored and advanced.
func parseOTPAuth(raw string) (otp.Key, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return otp.Key{}, fmt.Errorf("%w: not a valid otpauth URI", otp.ErrInvalidKey)
	}
	if !strings.EqualFold(u.Host, "totp") {
		return otp.Key{}, fmt.Errorf("%w: only time-based (otpauth://totp/) keys are supported", otp.ErrInvalidKey)
	}
	q := u.Query()
	k := otp.Key{Digits: otp.DefaultDigits, Period: otp.DefaultPeriod}
	if v := q.Get("digits"); v != "" {
		if k.Digits, err = strconv.Atoi(v); err != nil {
			return otp.Key{}, fmt.Errorf("%w: digits must be a number", otp.ErrInvalidKey)
		}
	}
	if v := q.Get("period"); v != "" {
		if k.Period, err = strconv.Atoi(v); err != nil {
			return otp.Key{}, fmt.Errorf("%w: period must be a number", otp.ErrInvalidKey)
		}
	}
	switch strings.ToUpper(q.Get("algorithm")) {
	case "", "SHA1":
		k.Algorithm = otp.SHA1
	case "SHA256":
		k.Algorithm = otp.SHA256
	case "SHA512":
		k.Algorithm = otp.SHA512
	default:
		return otp.Key{}, fmt.Errorf("%w: algorithm must be SHA1, SHA256 or SHA512", otp.ErrInvalidKey)
	}
	if k.Secret, err = decodeBase32(q.Get("secret")); err != nil {
		return otp.Key{}, err
	}
	if err := k.Validate(); err != nil {
		clear(k.Secret)
		return otp.Key{}, err
	}
	return k, nil
}

// decodeBase32 decodes a secret as services print it: any case, with or
// without padding, spaces allowed between groups.
func decodeBase32(s string) ([]byte, error) {
	s = strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(s))
	if s == "" {
		return nil, fmt.Errorf("%w: the secret is empty", otp.ErrInvalidKey)
	}
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	// A lone character decodes to no bytes without an error: no key at all.
	if err != nil || len(b) == 0 {
		clear(b)
		return nil, fmt.Errorf("%w: the secret is not base32", otp.ErrInvalidKey)
	}
	return b, nil
}

// CodeFromNotes is the current code for the secret in notes, with how long it
// stays valid.
func CodeFromNotes(notes []byte, now time.Time) (code string, left time.Duration, err error) {
	k, err := findKey(notes)
	if err != nil {
		return "", 0, err
	}
	defer clear(k.Secret)
	code, err = k.Code(now)
	if err != nil {
		return "", 0, err
	}
	return code, k.Remaining(now), nil
}
