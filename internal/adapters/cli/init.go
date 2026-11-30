package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"save_pwd/internal/app"
)

func newInitCommand(d Deps, locator vaultLocator, secrets *secretSource) *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Create a new encrypted vault",
		Args:  cobra.NoArgs,
		RunE: action(func(cmd *cobra.Command, _ []string) error {
			path, err := locator.resolve()
			if err != nil {
				return err
			}
			mp, err := secrets.newMaster()
			if err != nil {
				return err
			}
			defer mp.Wipe()
			return runInit(cmd, d, path, mp)
		}),
	}
}

// kdfReporter is the optional store capability init asks after creating the
// vault: the key-derivation cost it tuned to this machine, "" when it did not.
type kdfReporter interface{ KDFSummary() string }

func runInit(cmd *cobra.Command, d Deps, path string, mp app.MasterPassword) error {
	store := d.NewStore(path)
	svc := app.NewService(store, d.Clock)
	if err := svc.Init(cmd.Context(), mp); err != nil {
		return vaultFailure(err, path)
	}
	if err := printResult(d.Streams.Out, "Created vault at %s\n", path); err != nil {
		return err
	}
	if r, ok := store.(kdfReporter); ok && r.KDFSummary() != "" {
		fmt.Fprintf(d.Streams.Err, "%s: note: key derivation: %s\n", programName, r.KDFSummary())
	}
	warnIfWeakMaster(d.Streams.Err, mp)
	return nil
}

// warnIfWeakMaster flags a master password that met the hard minimum but is
// short of the recommended length; like warnIfWeak, a failed write of a
// warning is not worth failing an init that already created the vault.
func warnIfWeakMaster(w io.Writer, mp app.MasterPassword) {
	if mp.IsWeak() {
		fmt.Fprintf(w, "%s: warning: a %d-character master password is weak; use at least %d\n",
			programName, mp.Length(), app.WeakMasterBelow)
	}
}
