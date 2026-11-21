package cli

import (
	"fmt"
	"io"

	"save_pwd/internal/app"
)

// exposureReporter is the optional store capability the CLI asks after an
// unlock: Exposed is true only after a successful Load of a vault file that
// other accounts can read.
type exposureReporter interface{ Exposed() bool }

// warnIfExposed prints the platform's exposure warning for path to w when
// store implements exposureReporter and reports true. A failed write is
// ignored, like warnIfWeak.
func warnIfExposed(w io.Writer, store app.VaultStore, path string) {
	reporter, ok := store.(exposureReporter)
	if !ok || !reporter.Exposed() {
		return
	}
	fmt.Fprintln(w, exposureWarning(path))
}
