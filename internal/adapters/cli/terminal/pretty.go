package terminal

import (
	"os"

	"golang.org/x/term"
)

// PrettyOutput reports whether get and list may style their output for a
// person: stdout is a terminal that understands colour, NO_COLOR is unset or
// empty (https://no-color.org) and TERM is not "dumb". Anything else (a pipe,
// a file, a script) gets the plain, stable format.
func PrettyOutput(stdoutIsTerminal bool, lookupEnv func(string) (string, bool)) bool {
	if !stdoutIsTerminal {
		return false
	}
	if v, ok := lookupEnv("NO_COLOR"); ok && v != "" {
		return false
	}
	if v, _ := lookupEnv("TERM"); v == "dumb" {
		return false
	}
	return true
}

// StdoutIsPretty is PrettyOutput for the process's real stdout, with colour
// codes turned on where the console needs it (Windows).
func StdoutIsPretty(stdout *os.File, lookupEnv func(string) (string, bool)) bool {
	return PrettyOutput(term.IsTerminal(int(stdout.Fd())) && enableANSI(stdout), lookupEnv)
}
