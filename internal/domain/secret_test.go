package domain_test

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"save_pwd/internal/domain"
)

func TestSecretIsMaskedInFormattingAndSlog(t *testing.T) {
	t.Parallel()

	pw, err := domain.NewPassword([]byte("hunter2-secret"))
	if err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"%v", "%s", "%+v", "%#v"} {
		if got := fmt.Sprintf(verb, pw); strings.Contains(got, "hunter2") || !strings.Contains(got, "********") {
			t.Errorf("%s = %q, want the mask only", verb, got)
		}
	}
	if got := fmt.Sprintf("%+v", struct{ P domain.Secret }{pw}); strings.Contains(got, "hunter2") {
		t.Errorf("struct formatting leaked the secret: %q", got)
	}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("saving", "password", pw)
	if strings.Contains(buf.String(), "hunter2") || !strings.Contains(buf.String(), "password=********") {
		t.Errorf("slog output = %q, want password=********", buf.String())
	}
}

func TestNewPasswordOwnsAndValidatesItsBuffer(t *testing.T) {
	t.Parallel()

	b := []byte("p\x00ss \xc3\xa9")
	pw, err := domain.NewPassword(b)
	if err != nil || !bytes.Equal(pw.Bytes(), []byte("p\x00ss \xc3\xa9")) {
		t.Fatalf("NewPassword = %q, %v; want the bytes kept exactly", pw.Bytes(), err)
	}
	pw.Wipe()
	if !bytes.Equal(b, make([]byte, len(b))) {
		t.Fatal("Wipe did not clear the caller's buffer, which the secret owns")
	}

	tests := []struct {
		name string
		in   []byte
		want string
	}{
		{name: "empty", in: []byte{}, want: "password must not be empty"},
		{name: "invalid UTF-8", in: []byte("pw\xffsecret"), want: "password must be valid UTF-8"},
		{name: "too long", in: bytes.Repeat([]byte("p"), 1025), want: "password must be at most 1024 bytes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := domain.NewPassword(tt.in)
			if !errors.Is(err, domain.ErrInvalid) || !strings.HasPrefix(err.Error(), tt.want) {
				t.Fatalf("NewPassword = %v, want %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "secret") {
				t.Fatalf("error %q echoes the value", err)
			}
			if !bytes.Equal(tt.in, make([]byte, len(tt.in))) {
				t.Fatal("a rejected password was not wiped")
			}
		})
	}
}

func TestNewNotesAllowsEmptyAndLimitsLength(t *testing.T) {
	t.Parallel()

	if n, err := domain.NewNotes(nil); err != nil || !n.IsZero() {
		t.Fatalf("NewNotes(nil) = %v, %v; want the zero Secret", n, err)
	}
	if _, err := domain.NewNotes(bytes.Repeat([]byte("n"), 8192)); err != nil {
		t.Fatalf("8192 bytes = %v, want accepted", err)
	}
	if _, err := domain.NewNotes(bytes.Repeat([]byte("n"), 8193)); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("8193 bytes = %v, want ErrInvalid", err)
	}
	if _, err := domain.NewNotes([]byte("x\xc3(")); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("invalid UTF-8 = %v, want ErrInvalid", err)
	}
}

func TestSecretEqual(t *testing.T) {
	t.Parallel()

	a, _ := domain.NewPassword([]byte("same"))
	b, _ := domain.NewPassword([]byte("same"))
	c, _ := domain.NewPassword([]byte("other"))
	if !a.Equal(b) || a.Equal(c) {
		t.Fatal("Equal compares the wrong thing")
	}
}

func TestEntryIDRoundTripsAndRejectsGarbage(t *testing.T) {
	t.Parallel()

	id := domain.NewEntryID()
	if id.IsZero() || id == domain.NewEntryID() {
		t.Fatal("NewEntryID is not random")
	}
	back, err := domain.ParseEntryID(id.String())
	if err != nil || back != id {
		t.Fatalf("ParseEntryID(String) = %v, %v", back, err)
	}
	for _, bad := range []string{"", "xyz", strings.Repeat("0", 32), strings.Repeat("g", 32), id.String() + "00"} {
		if _, err := domain.ParseEntryID(bad); !errors.Is(err, domain.ErrInvalid) {
			t.Errorf("ParseEntryID(%q) = %v, want ErrInvalid", bad, err)
		}
	}
}
