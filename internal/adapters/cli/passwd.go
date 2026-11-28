package cli

import (
	"context"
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
			sess, err := vaultService(d, path).Open(cmd.Context(), app.MasterCredential(mp))
			if err != nil {
				return vaultFailure(err, path)
			}
			defer sess.Wipe()
			next, err := secrets.replacementMaster()
			if err != nil {
				return err
			}
			defer next.Wipe()
			if err := sess.ChangeMaster(cmd.Context(), next); err != nil {
				return vaultFailure(err, path)
			}
			forgetAfterPasswd(cmd.Context(), d.Agent, secrets, path)
			if _, err := fmt.Fprintf(d.Streams.Out, "Master password changed for vault at %s\n", path); err != nil {
				return fmt.Errorf("write result: %w", err)
			}
			warnIfWeakMaster(d.Streams.Err, next)
			return nil
		}),
	}
}

// forgetAfterPasswd drops the agent's key for the vault at path, which the
// change just made useless. passwd never reads that key: proving the current
// master password is the point, so a stolen key cannot lock the owner out.
// With --password-stdin or --no-agent the agent is left alone; a stale key it
// still holds is forgotten on its next failed use. Failure is ignored, since
// the key can no longer open the file anyway.
func forgetAfterPasswd(ctx context.Context, agent Agent, secrets *secretSource, path string) {
	if !secrets.agentAllowed() {
		return
	}
	index, err := agentPath(path)
	if err != nil {
		return
	}
	_ = agent.Forget(ctx, index)
}
