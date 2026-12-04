package cli

import (
	"context"
	"io"

	"github.com/spf13/cobra"

	"nook/internal/app"
)

func newInitCommand(env *commandEnv) *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Create a new encrypted vault",
		Long: "Create a new encrypted vault, protected by a master password.\n" +
			"With --key-file PATH it also needs that file to open: an existing file is used as it is, " +
			"and a missing one is created with 32 random bytes. Keep a copy of the key file; " +
			"without it the vault cannot be opened.",
		Args: cobra.NoArgs,
		RunE: action(func(cmd *cobra.Command, _ []string) error {
			path, err := env.vaultPath()
			if err != nil {
				return err
			}
			mp, err := env.secrets.newMaster()
			if err != nil {
				return err
			}
			defer mp.Wipe()
			// A key file is settled after the password, so a mistyped
			// confirmation creates no file.
			createdKeyFile := ""
			if keyFile, ok := env.secrets.keyFilePath(); ok {
				digest, created, err := env.secrets.keyFileForNewVault(keyFile)
				if err != nil {
					return err
				}
				mp = mp.WithKeyFile(digest)
				if created {
					createdKeyFile = keyFile
				}
			}
			if err := createVault(cmd.Context(), env, path, mp); err != nil {
				return err
			}
			if createdKeyFile != "" {
				noteCreatedKeyFile(env.Streams.Err, createdKeyFile)
			}
			return nil
		}),
	}
}

// kdfReporter is the optional store capability init asks after creating the
// vault: the key-derivation cost it tuned to this machine, "" when it did not.
type kdfReporter interface{ KDFSummary() string }

func createVault(ctx context.Context, env *commandEnv, path string, mp app.MasterPassword) error {
	store := env.NewStore(path)
	if err := app.NewService(store, env.Clock).Init(ctx, mp); err != nil {
		return vaultFailure(err, path)
	}
	if err := printResult(env.Streams.Out, "Created vault at %s\n", path); err != nil {
		return err
	}
	if r, ok := store.(kdfReporter); ok && r.KDFSummary() != "" {
		notef(env.Streams.Err, "key derivation: %s", r.KDFSummary())
	}
	warnIfWeakMaster(env.Streams.Err, mp)
	return nil
}

// warnIfWeakMaster flags a master password that met the hard minimum but is
// short of the recommended length.
func warnIfWeakMaster(w io.Writer, mp app.MasterPassword) {
	if mp.IsWeak() {
		warnf(w, "a %d-character master password is weak; use at least %d", mp.Length(), app.WeakMasterBelow)
	}
}
