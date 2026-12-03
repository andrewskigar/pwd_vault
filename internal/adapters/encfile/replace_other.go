//go:build !windows

package encfile

import (
	"errors"
	"os"
	"path/filepath"
)

// replaceFile renames oldpath over newpath, then syncs newpath's directory so
// the rename itself reaches the disk. Without that sync, a power loss right
// after a save can bring the directory back pointing at the previous vault,
// silently losing the change.
//
// The directory sync is best effort: by then the rename has happened and the
// new vault is in place, so reporting a failure would tell the user a save
// failed that in fact took effect. Some filesystems also refuse to sync a
// directory at all.
func replaceFile(oldpath, newpath string) error {
	if err := os.Rename(oldpath, newpath); err != nil {
		return err
	}
	_ = syncDir(filepath.Dir(newpath))
	return nil
}

// syncDir flushes dir's entries to the disk.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
