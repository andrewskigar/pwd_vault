//go:build !windows

package cli

import "os"

// enableANSI needs nothing outside Windows: terminals there read colour
// escape codes as they are.
func enableANSI(*os.File) bool { return true }
