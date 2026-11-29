package encfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// ErrFileExists means WritePrivateFile found something at the path; it never
// overwrites. It is fs.ErrExist, so callers need not import this package.
var ErrFileExists = fs.ErrExist

// WritePrivateFile creates path, which must not exist, restricts it to the
// owner exactly as the vault file is (0600, or on Windows a protected DACL
// for the user and SYSTEM) before any byte is written, then writes data and
// syncs. On any failure it removes the file. It is for plaintext that must
// never be readable by others, such as an export.
func WritePrivateFile(path string, data []byte) (err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s: %w", path, ErrFileExists)
	}
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(path)
		}
	}()
	if err := restrictFile(path); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", path, err)
	}
	return f.Close()
}
