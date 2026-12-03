package app_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"save_pwd/internal/app"
)

func TestMasterPasswordIsMasked(t *testing.T) {
	t.Parallel()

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
	t.Parallel()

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
	t.Parallel()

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

func TestMasterPasswordEqual(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		a, b string
		want bool
	}{
		{name: "equal", a: "hunter2-secret", b: "hunter2-secret", want: true},
		{name: "different bytes, same length", a: "hunter2-secret", b: "hunter3-secret", want: false},
		{name: "different length", a: "hunter2-secret", b: "hunter2-secre", want: false},
		{name: "prefix", a: "hunter2", b: "hunter2-secret", want: false},
		{name: "one empty", a: "", b: "hunter2-secret", want: false},
		{name: "both empty", a: "", b: "", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := app.NewMasterPassword([]byte(tt.a))
			b := app.NewMasterPassword([]byte(tt.b))

			if got := a.Equal(b); got != tt.want {
				t.Errorf("Equal = %v, want %v", got, tt.want)
			}
			if got := b.Equal(a); got != tt.want {
				t.Errorf("reversed Equal = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestWeakMasterBelowIsTwelve(t *testing.T) {
	t.Parallel()

	if app.WeakMasterBelow != 12 {
		t.Fatalf("WeakMasterBelow = %d, want 12", app.WeakMasterBelow)
	}
}

func TestMasterPasswordKeyFileIsPartOfEqualityAndWipe(t *testing.T) {
	t.Parallel()

	digest := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	plain := app.NewMasterPassword([]byte("correct horse"))
	withA := app.NewMasterPassword([]byte("correct horse")).WithKeyFile(digest(0xA))
	withA2 := app.NewMasterPassword([]byte("correct horse")).WithKeyFile(digest(0xA))
	withB := app.NewMasterPassword([]byte("correct horse")).WithKeyFile(digest(0xB))

	if plain.HasKeyFile() || !withA.HasKeyFile() {
		t.Fatal("HasKeyFile does not follow WithKeyFile")
	}
	if !withA.Equal(withA2) {
		t.Fatal("the same password and key file are not equal")
	}
	// Adding or changing only the key file is a real change for passwd.
	if plain.Equal(withA) || withA.Equal(withB) {
		t.Fatal("a different key file compared equal")
	}

	kf := withA.KeyFile()
	withA.Wipe()
	if !bytes.Equal(kf, make([]byte, 32)) || !bytes.Equal(withA.Bytes(), make([]byte, len("correct horse"))) {
		t.Fatal("Wipe left the password or the key file digest")
	}
}
