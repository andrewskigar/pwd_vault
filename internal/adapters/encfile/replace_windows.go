package encfile

import (
	"os"

	"golang.org/x/sys/windows"
)

// replaceFile renames oldpath over newpath and returns only once the rename
// is flushed to the disk (MOVEFILE_WRITE_THROUGH), so a power loss right after
// a save cannot bring back the previous vault. os.Rename passes no such flag,
// and Windows cannot sync a directory the way Unix does.
func replaceFile(oldpath, newpath string) error {
	from, err := windows.UTF16PtrFromString(oldpath)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	to, err := windows.UTF16PtrFromString(newpath)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	return nil
}
