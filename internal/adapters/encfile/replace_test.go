package encfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReplaceFileMovesTheNewFileOverTheOld(t *testing.T) {
	t.Parallel()

	for _, existing := range []bool{true, false} {
		dir := t.TempDir()
		target := filepath.Join(dir, "vault.db")
		tmp := filepath.Join(dir, ".vault-1.tmp")
		if existing {
			writeTestFile(t, target, "old vault")
		}
		writeTestFile(t, tmp, "new vault")

		if err := replaceFile(tmp, target); err != nil {
			t.Fatalf("existing=%v: replaceFile: %v", existing, err)
		}

		if got, err := os.ReadFile(target); err != nil || string(got) != "new vault" {
			t.Fatalf("existing=%v: target = %q (%v), want the new vault", existing, got, err)
		}
		if _, err := os.Stat(tmp); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("existing=%v: temp file still there (%v)", existing, err)
		}
	}
}

func TestReplaceFileFailureKeepsTheOldFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	target := filepath.Join(dir, "vault.db")
	writeTestFile(t, target, "old vault")

	err := replaceFile(filepath.Join(dir, "missing.tmp"), target)

	var linkErr *os.LinkError
	if !errors.As(err, &linkErr) || linkErr.Op != "rename" {
		t.Fatalf("err = %v, want a rename *os.LinkError", err)
	}
	if got, _ := os.ReadFile(target); string(got) != "old vault" {
		t.Fatalf("target = %q, want the old vault kept", got)
	}
}
