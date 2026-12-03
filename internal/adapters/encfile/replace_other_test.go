//go:build !windows

package encfile

import (
	"path/filepath"
	"testing"
)

func TestSyncDirFlushesARealDirectoryAndReportsAMissingOne(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := syncDir(dir); err != nil {
		t.Fatalf("syncDir(%s) = %v, want nil", dir, err)
	}
	if err := syncDir(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("syncDir of a missing directory returned no error")
	}
}
