package cli

// exposureWarning names the vault other accounts can access. There is no
// one-line fix to suggest for a DACL, so it says what repairs it: the next
// save writes the owner-only DACL.
func exposureWarning(path string) string {
	return programName + ": warning: " + path + " is accessible to other users; " +
		programName + " restricts it to you and SYSTEM on the next change it saves"
}
