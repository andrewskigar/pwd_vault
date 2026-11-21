//go:build !windows

package encfile

import (
	"fmt"
	"os"
)

// restrictFile makes path readable and writable by its owner only. The mode
// is set explicitly so the umask can neither loosen nor over-tighten it.
func restrictFile(path string) error {
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("restrict vault permissions: %w", err)
	}
	return nil
}

// restrictDir limits a directory this store created to its owner.
func restrictDir(path string) error {
	if err := os.Chmod(path, 0o700); err != nil {
		return fmt.Errorf("restrict vault permissions: %w", err)
	}
	return nil
}

// exposedToOthers reports whether path grants its group or others any
// permission bit. Only the file is judged, not its directory; a file that
// cannot be stat'ed is not reported.
func exposedToOthers(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.Mode().Perm()&0o077 != 0
}
