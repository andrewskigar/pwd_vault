package totp

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode"
)

// totpErrors are the only reasons findKey gives. They are fixed text, so an
// error can never carry a piece of the notes, the secret included.
var totpErrors = []string{
	ErrNoSecret.Error(),
	"invalid one-time password key: not a valid otpauth URI",
	"invalid one-time password key: only time-based (otpauth://totp/) keys are supported",
	"invalid one-time password key: digits must be a number",
	"invalid one-time password key: period must be a number",
	"invalid one-time password key: algorithm must be SHA1, SHA256 or SHA512",
	"invalid one-time password key: the secret is empty",
	"invalid one-time password key: the secret is not base32",
	"invalid one-time password key: digits must be 6 to 8",
	"invalid one-time password key: the period must be 1 to 3600 seconds",
	"invalid one-time password key: unknown algorithm",
}

// hasSecretLine is findKey's trigger written independently: a line that,
// trimmed, starts with otpauth:// or totp: in any case.
func hasSecretLine(notes []byte) bool {
	for _, line := range strings.Split(string(notes), "\n") {
		line = strings.ToLower(strings.TrimFunc(line, unicode.IsSpace))
		if strings.HasPrefix(line, "otpauth://") || strings.HasPrefix(line, "totp:") {
			return true
		}
	}
	return false
}

// FuzzFindTOTP feeds arbitrary notes to the TOTP secret parser. Notes come
// from users and from import files written by other programs, so whatever
// arrives it must never panic, must either return a key that produces
// well-formed codes or one of its fixed errors, must not alias the notes,
// and must give the same answer twice.
func FuzzFindTOTP(f *testing.F) {
	for _, seed := range []string{
		"",
		"just notes",
		"TOTP: JBSWY3DPEHPK3PXP",
		"totp: jbsw y3dp ehpk 3pxp",
		"recovery codes elsewhere\nTOTP: otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
		"otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=60&algorithm=SHA512",
		"otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1",
		"otpauth://totp/x?secret=&digits=6",
		"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=99",
		"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=-30",
		"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
		"otpauth://%zz",
		"TOTP: not*base32!",
		"TOTP:",
		"  \tOTPAUTH://TOTP/x?SECRET=JBSWY3DPEHPK3PXP  \r",
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, notes []byte) {
		original := bytes.Clone(notes)
		k, err := findKey(notes)

		if !bytes.Equal(notes, original) {
			t.Fatal("findKey changed the notes it was given")
		}
		again, errAgain := findKey(notes)
		if (err == nil) != (errAgain == nil) || (err != nil && err.Error() != errAgain.Error()) ||
			!bytes.Equal(k.Secret, again.Secret) || k.Digits != again.Digits || k.Period != again.Period || k.Algorithm != again.Algorithm {
			t.Fatalf("two calls disagree: %v / %v", err, errAgain)
		}

		if err != nil {
			if k.Secret != nil {
				t.Fatalf("a failed parse returned a secret (%v)", err)
			}
			msg := err.Error()
			known := false
			for _, want := range totpErrors {
				known = known || msg == want
			}
			if !known {
				t.Fatalf("unexpected error text %q", msg)
			}
			if errors.Is(err, ErrNoSecret) == hasSecretLine(notes) {
				t.Fatalf("ErrNoSecret is %v, but a secret line is present: %v", errors.Is(err, ErrNoSecret), hasSecretLine(notes))
			}
			return
		}

		if !hasSecretLine(notes) {
			t.Fatal("a key came from notes without a secret line")
		}
		if verr := k.Validate(); verr != nil {
			t.Fatalf("returned key is invalid: %v", verr)
		}
		if len(notes) > 0 && len(k.Secret) > 0 {
			k.Secret[0] ^= 0xff
			changed := !bytes.Equal(notes, original)
			k.Secret[0] ^= 0xff
			if changed {
				t.Fatal("the returned secret aliases the notes")
			}
		}
		for _, at := range []time.Time{time.Unix(0, 0), time.Unix(-1, 0), time.Unix(1111111109, 0), time.Unix(1<<40, 0)} {
			code, cerr := k.Code(at)
			if cerr != nil {
				t.Fatalf("Code(%v): %v", at, cerr)
			}
			if len(code) != k.Digits || strings.Trim(code, "0123456789") != "" {
				t.Fatalf("Code(%v) = %q, want %d digits", at, code, k.Digits)
			}
			if left := k.Remaining(at); left <= 0 || left > time.Duration(k.Period)*time.Second {
				t.Fatalf("Remaining(%v) = %v outside (0, %ds]", at, left, k.Period)
			}
		}
	})
}
