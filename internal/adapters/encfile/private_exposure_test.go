package encfile

import (
	"path/filepath"
	"testing"
)

// The export is judged by the same rule as the vault: no other account may
// read it (mode bits on Unix, the DACL on Windows).
func TestWritePrivateFileIsNotExposedToOthers(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "export.csv")
	if err := WritePrivateFile(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if exposedToOthers(path) {
		t.Fatal("the export file is readable by other accounts")
	}
}
