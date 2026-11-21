package app_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"save_pwd/internal/app"
)

func TestMasterPasswordIsMasked(t *testing.T) {
	mp := app.NewMasterPassword([]byte("hunter2-secret"))

	for _, verb := range []string{"%v", "%s", "%+v", "%#v"} {
		t.Run(verb, func(t *testing.T) {
			got := fmt.Sprintf(verb, mp)
			if strings.Contains(got, "hunter2") || strings.Contains(got, "104") {
				t.Fatalf("%s leaked the secret: %q", verb, got)
			}
			if !strings.Contains(got, "********") {
				t.Fatalf("%s = %q, want it to contain ********", verb, got)
			}
		})
	}
}

func TestMasterPasswordWipeClearsTheSourceBuffer(t *testing.T) {
	src := []byte("hunter2-secret")
	mp := app.NewMasterPassword(src)
	if !bytes.Equal(mp.Bytes(), []byte("hunter2-secret")) {
		t.Fatalf("Bytes() = %q, want the source bytes", mp.Bytes())
	}

	mp.Wipe()

	if !bytes.Equal(src, make([]byte, len(src))) {
		t.Fatalf("source buffer = %q after Wipe, want all zero", src)
	}
}

func TestMasterPasswordLengthAndIsWeak(t *testing.T) {
	tests := []struct {
		name       string
		secret     string
		wantLength int
		wantWeak   bool
	}{
		{name: "7 ASCII", secret: "abcdefg", wantLength: 7, wantWeak: true},
		{name: "8 ASCII", secret: "abcdefgh", wantLength: 8, wantWeak: true},
		{name: "11 ASCII", secret: "abcdefghijk", wantLength: 11, wantWeak: true},
		{name: "12 ASCII", secret: "abcdefghijkl", wantLength: 12, wantWeak: false},
		// 11 characters in 15 bytes: the threshold counts characters, not bytes.
		{name: "11 runes in 15 bytes", secret: "pässwörd-äö", wantLength: 11, wantWeak: true},
		{name: "8 runes in 10 bytes", secret: "pässwörd", wantLength: 8, wantWeak: true},
		{name: "12 runes in 17 bytes", secret: "pässwörd-äöü", wantLength: 12, wantWeak: false},
		{name: "invalid UTF-8 bytes count one each", secret: "\xff\xfe\xfdabcdefghi", wantLength: 12, wantWeak: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mp := app.NewMasterPassword([]byte(tt.secret))

			if got := mp.Length(); got != tt.wantLength {
				t.Errorf("Length() = %d, want %d", got, tt.wantLength)
			}
			if got := mp.IsWeak(); got != tt.wantWeak {
				t.Errorf("IsWeak() = %v, want %v", got, tt.wantWeak)
			}
		})
	}
}

func TestWeakMasterBelowIsTwelve(t *testing.T) {
	if app.WeakMasterBelow != 12 {
		t.Fatalf("WeakMasterBelow = %d, want 12", app.WeakMasterBelow)
	}
}
