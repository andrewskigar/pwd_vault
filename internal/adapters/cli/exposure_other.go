//go:build !windows

package cli

// exposureWarning names the vault other users can read and the command that
// fixes it now; the next save would also rewrite it owner-only.
func exposureWarning(path string) string {
	return programName + ": warning: " + path + " is readable by other users; restrict it with chmod 600 " + shellQuote(path)
}
