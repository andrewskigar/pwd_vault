package otp_test

import (
	"errors"
	"testing"
	"time"

	"save_pwd/internal/otp"
)

// The test vectors of RFC 6238, appendix B: 8 digits, a 30-second step, and
// the ASCII secrets the RFC gives for each hash.
func TestCodeMatchesTheRFC6238Vectors(t *testing.T) {
	t.Parallel()

	secrets := map[otp.Algorithm]string{
		otp.SHA1:   "12345678901234567890",
		otp.SHA256: "12345678901234567890123456789012",
		otp.SHA512: "1234567890123456789012345678901234567890123456789012345678901234",
	}
	vectors := []struct {
		unix int64
		want map[otp.Algorithm]string
	}{
		{59, map[otp.Algorithm]string{otp.SHA1: "94287082", otp.SHA256: "46119246", otp.SHA512: "90693936"}},
		{1111111109, map[otp.Algorithm]string{otp.SHA1: "07081804", otp.SHA256: "68084774", otp.SHA512: "25091201"}},
		{1111111111, map[otp.Algorithm]string{otp.SHA1: "14050471", otp.SHA256: "67062674", otp.SHA512: "99943326"}},
		{1234567890, map[otp.Algorithm]string{otp.SHA1: "89005924", otp.SHA256: "91819424", otp.SHA512: "93441116"}},
		{2000000000, map[otp.Algorithm]string{otp.SHA1: "69279037", otp.SHA256: "90698825", otp.SHA512: "38618901"}},
		{20000000000, map[otp.Algorithm]string{otp.SHA1: "65353130", otp.SHA256: "77737706", otp.SHA512: "47863826"}},
	}
	for _, v := range vectors {
		for alg, want := range v.want {
			k := otp.Key{Secret: []byte(secrets[alg]), Digits: 8, Period: 30, Algorithm: alg}
			got, err := k.Code(time.Unix(v.unix, 0))
			if err != nil || got != want {
				t.Errorf("alg %d at %d: Code = %q, %v; want %q", alg, v.unix, got, err, want)
			}
		}
	}
}

func TestSixDigitCodesAreTheLastSixOfTheTruncation(t *testing.T) {
	t.Parallel()

	k := otp.Key{Secret: []byte("12345678901234567890"), Digits: 6, Period: 30}
	got, err := k.Code(time.Unix(1111111109, 0))
	if err != nil || got != "081804" { // the 8-digit vector is 07081804
		t.Fatalf("Code = %q, %v; want 081804", got, err)
	}
}

func TestRemainingCountsDownToTheNextStep(t *testing.T) {
	t.Parallel()

	k := otp.Key{Secret: []byte("x"), Digits: 6, Period: 30}
	for unix, want := range map[int64]time.Duration{60: 30 * time.Second, 61: 29 * time.Second, 89: time.Second} {
		if got := k.Remaining(time.Unix(unix, 0)); got != want {
			t.Errorf("Remaining at %d = %v, want %v", unix, got, want)
		}
	}
}

func TestInvalidKeysAreRefused(t *testing.T) {
	t.Parallel()

	ok := otp.Key{Secret: []byte("secret"), Digits: 6, Period: 30}
	for name, k := range map[string]otp.Key{
		"empty secret": {Digits: 6, Period: 30},
		"5 digits":     {Secret: ok.Secret, Digits: 5, Period: 30},
		"9 digits":     {Secret: ok.Secret, Digits: 9, Period: 30},
		"zero period":  {Secret: ok.Secret, Digits: 6},
		"unknown hash": {Secret: ok.Secret, Digits: 6, Period: 30, Algorithm: 7},
	} {
		if _, err := k.Code(time.Unix(0, 0)); !errors.Is(err, otp.ErrInvalidKey) {
			t.Errorf("%s: err = %v, want ErrInvalidKey", name, err)
		}
	}
	if _, err := ok.Code(time.Unix(0, 0)); err != nil {
		t.Fatalf("a valid key: %v", err)
	}
}
