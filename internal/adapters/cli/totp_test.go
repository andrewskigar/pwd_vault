package cli_test

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

// rfcSecret is RFC 6238's SHA1 test secret; at rfcTime its 8-digit code is
// 07081804, so the 6-digit one is 081804.
const rfcSecret = "12345678901234567890"

var rfcTime = time.Unix(1111111109, 0)

func b32(s string) string { return base32.StdEncoding.EncodeToString([]byte(s)) }

// vaultWithNotes returns a vault whose github entry has notes.
func vaultWithNotes(t *testing.T, notes string) string {
	t.Helper()
	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword)
	if code := h.run(t, "--vault", path, "update", "github", "--notes", notes); code != 0 {
		t.Fatalf("update exit = %d (stderr %q)", code, h.stderr.String())
	}
	return path
}

func totpAt(t *testing.T, path string, at time.Time) (string, string, int) {
	t.Helper()
	h := newVaultHarness(t, masterPassword)
	h.deps.Clock = func() time.Time { return at }
	code := h.run(t, "--vault", path, "get", "github", "--field", "totp")
	return h.stdout.String(), h.stderr.String(), code
}

func TestGetFieldTOTPComputesTheCurrentCode(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, notes, want string
	}{
		{name: "import's TOTP line", notes: "recovery codes elsewhere\nTOTP: otpauth://totp/GitHub:alice?secret=" + b32(rfcSecret) + "&issuer=GitHub", want: "081804"},
		{name: "a bare base32 secret, spaced and lowercase", notes: "totp: " + strings.ToLower(spaced(b32(rfcSecret))), want: "081804"},
		{name: "a URI on its own line, 8 digits", notes: "otpauth://totp/x?secret=" + b32(rfcSecret) + "&digits=8", want: "07081804"},
		{name: "SHA256", notes: "otpauth://totp/x?algorithm=SHA256&digits=8&secret=" + b32("12345678901234567890123456789012"), want: "68084774"},
		{name: "a 60-second period", notes: "otpauth://totp/x?period=60&digits=8&secret=" + b32(rfcSecret), want: wantPeriod60(t)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithNotes(t, tt.notes)

			out, errOut, code := totpAt(t, path, rfcTime)

			if code != 0 || out != tt.want+"\n" || errOut != "" {
				t.Fatalf("exit %d, stdout %q, stderr %q; want %q only", code, out, errOut, tt.want)
			}
		})
	}
}

func spaced(s string) string {
	var b strings.Builder
	for i, r := range strings.TrimRight(s, "=") {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// wantPeriod60 is the 30-second code at half the time: same step count.
func wantPeriod60(t *testing.T) string {
	t.Helper()
	path := vaultWithNotes(t, "otpauth://totp/x?digits=8&secret="+b32(rfcSecret))
	out, _, code := totpAt(t, path, time.Unix(rfcTime.Unix()/2, 0))
	if code != 0 {
		t.Fatalf("reference code: exit %d", code)
	}
	return strings.TrimSuffix(out, "\n")
}

func TestGetFieldTOTPFailures(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, notes, stderr string
	}{
		{name: "no secret", notes: "just notes", stderr: "nook: entry \"github\" has no TOTP secret in its notes"},
		{name: "a counter key", notes: "otpauth://hotp/x?secret=" + b32(rfcSecret), stderr: "nook: the TOTP secret in the notes of \"github\" is unusable: invalid one-time password key: only time-based (otpauth://totp/) keys are supported"},
		{name: "not base32", notes: "TOTP: not*base32!", stderr: "nook: the TOTP secret in the notes of \"github\" is unusable: invalid one-time password key: the secret is not base32"},
		{name: "one base32 character, which decodes to nothing", notes: "TOTP: 2", stderr: "nook: the TOTP secret in the notes of \"github\" is unusable: invalid one-time password key: the secret is not base32"},
		{name: "5 digits", notes: "otpauth://totp/x?digits=5&secret=" + b32(rfcSecret), stderr: "nook: the TOTP secret in the notes of \"github\" is unusable: invalid one-time password key: digits must be 6 to 8"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithNotes(t, tt.notes)

			out, errOut, code := totpAt(t, path, rfcTime)

			if code != 1 || out != "" || !strings.HasPrefix(errOut, tt.stderr) {
				t.Fatalf("exit %d, stdout %q, stderr %q; want 1 and %q", code, out, errOut, tt.stderr)
			}
		})
	}
}

func TestCopyFieldTOTPCopiesTheCode(t *testing.T) {
	t.Parallel()

	path := vaultWithNotes(t, "TOTP: "+b32(rfcSecret))
	h := newCopyHarness(t, masterPassword)
	h.deps.Clock = func() time.Time { return rfcTime }

	if code := h.run(t, "--vault", path, "get", "github", "--copy", "--field", "totp"); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
	}
	h.assertOps(t, "Set(081804)", "Get", "Set()")
	if got, want := h.stderr.String(), copyFieldNotice("TOTP code", "30s")+clearedLine; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}

func TestPrettyCardShowsTheCurrentCode(t *testing.T) {
	t.Parallel()

	path := vaultWithNotes(t, "TOTP: "+b32(rfcSecret))
	h := prettyHarness(t, rfcTime, masterPassword)

	if code := h.run(t, "--vault", path, "get", "github"); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
	}
	// 1111111109 is 29 s into its 30 s step: 1 s left.
	if want := "<dim>One-time</>  <bold>081 804</>  <dim>1s left</>\n"; !strings.Contains(readableStyles(h.stdout.String()), want) {
		t.Fatalf("card =\n%s\nwant a line %q", readableStyles(h.stdout.String()), want)
	}

	plain := newVaultHarness(t, masterPassword)
	plain.run(t, "--vault", path, "get", "github")
	if strings.Contains(plain.stdout.String(), "One-time") {
		t.Fatal("the plain block gained a One-time row")
	}
}
