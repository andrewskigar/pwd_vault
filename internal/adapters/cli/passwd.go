package cli

import (
	"bytes"
	"context"

	"github.com/spf13/cobra"

	"save_pwd/internal/app"
)

type passwdOptions struct {
	newKeyFile string
	noKeyFile  bool
}

func newPasswdCommand(d Deps, locator vaultLocator, secrets *secretSource) *cobra.Command {
	var opts passwdOptions
	cmd := &cobra.Command{
		Use:   "passwd",
		Short: "Change the master password and re-encrypt the vault",
		Long: "Change the master password and re-encrypt the vault under a new vault key.\n" +
			"A vault that needs a key file keeps needing the same one, unless --new-key-file PATH " +
			"switches to another (created if missing) or --no-key-file drops it. " +
			"--new-key-file also adds a key file to a vault that had none.",
		Args: cobra.NoArgs,
		RunE: action(func(cmd *cobra.Command, _ []string) error {
			if opts.newKeyFile != "" && opts.noKeyFile {
				return usageError{err: mutuallyExclusive(flagNewKeyFile, flagNoKeyFile)}
			}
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
			next, created, err := opts.keyFileFor(secrets, mp, next)
			if err != nil {
				return err
			}
			// The deferred Wipe above holds the copy without the digest.
			defer next.Wipe()
			if err := sess.ChangeMaster(cmd.Context(), next); err != nil {
				return vaultFailure(err, path)
			}
			forgetAfterPasswd(cmd.Context(), d.Agent, secrets, path)
			if err := printResult(d.Streams.Out, "Master password changed for vault at %s\n", path); err != nil {
				return err
			}
			if created != "" {
				noteCreatedKeyFile(d.Streams.Err, created)
			}
			warnIfWeakMaster(d.Streams.Err, next)
			return nil
		}),
	}
	cmd.Flags().StringVar(&opts.newKeyFile, flagNewKeyFile, "",
		"key file the vault needs from now on, created if missing")
	cmd.Flags().BoolVar(&opts.noKeyFile, flagNoKeyFile, false,
		"stop requiring a key file")
	return cmd
}

// keyFileFor attaches to next the key file the vault needs after the change:
// the current one by default (a copy of current's digest), the
// --new-key-file one, or none with --no-key-file. created names a key file
// this call made.
func (o passwdOptions) keyFileFor(secrets *secretSource, current, next app.MasterPassword) (app.MasterPassword, string, error) {
	switch {
	case o.noKeyFile:
		return next, "", nil
	case o.newKeyFile != "":
		digest, made, err := secrets.keyFileForNewVault(o.newKeyFile)
		if err != nil {
			return next, "", err
		}
		created := ""
		if made {
			created = o.newKeyFile
		}
		return next.WithKeyFile(digest), created, nil
	case current.HasKeyFile():
		return next.WithKeyFile(bytes.Clone(current.KeyFile())), "", nil
	}
	return next, "", nil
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
