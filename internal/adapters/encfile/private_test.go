package encfile_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"save_pwd/internal/adapters/encfile"
)

func TestWritePrivateFileCreatesAnOwnerOnlyFileAndNeverOverwrites(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "export.csv")
	if err := encfile.WritePrivateFile(path, []byte("secret")); err != nil {
		t.Fatalf("WritePrivateFile: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "secret" {
		t.Fatalf("content = %q, %v", got, err)
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %o, want 600", info.Mode().Perm())
		}
	}
	if err := encfile.WritePrivateFile(path, []byte("other")); !errors.Is(err, encfile.ErrFileExists) {
		t.Fatalf("second write = %v, want ErrFileExists", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "secret" {
		t.Fatalf("the refused write changed the file to %q", got)
	}
}
