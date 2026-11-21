package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"save_pwd/internal/app"
)

func newPasswdCommand(d Deps, locator vaultLocator, secrets *secretSource) *cobra.Command {
	return &cobra.Command{
		Use:   "passwd",
		Short: "Change the master password and re-encrypt the vault",
		Args:  cobra.NoArgs,
		RunE: action(func(cmd *cobra.Command, _ []string) error {
			path, err := locator.resolve()
			if err != nil {
				return err
			}
			mp, err := secrets.master()
			if err != nil {
				return err
			}
			defer mp.Wipe()
			// Unlock before asking for the new password, so a wrong current
			// password or a missing vault fails before the user types more
			// and, with --password-stdin, before line 2 is read.
			store := d.NewStore(path)
			sess, err := app.NewService(store, d.Clock).Open(cmd.Context(), mp)
			if err != nil {
				return vaultFailure(err, path)
			}
			warnIfExposed(d.Streams.Err, store, path)
			next, err := secrets.replacementMaster()
			if err != nil {
				return err
			}
			defer next.Wipe()
			if err := sess.ChangeMaster(cmd.Context(), next); err != nil {
				return vaultFailure(err, path)
			}
			if _, err := fmt.Fprintf(d.Streams.Out, "Master password changed for vault at %s\n", path); err != nil {
				return fmt.Errorf("write result: %w", err)
			}
			warnIfWeakMaster(d.Streams.Err, next)
			return nil
		}),
	}
}
