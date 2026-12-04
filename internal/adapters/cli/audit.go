package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"nook/internal/adapters/cli/render"
	"nook/internal/app"
)

func newAuditCommand(env *commandEnv) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Check the vault offline for reused or short passwords and expired entries",
		Long: "Check the vault for passwords shared by several entries, passwords shorter than " +
			fmt.Sprint(app.ShortPasswordBelow) + " characters, and entries past their expiry date.\n" +
			"Only site and other entries' passwords are checked: cards hold PINs and notes hold text. " +
			"Expiry is checked for every kind.\n" +
			"Passwords are compared in memory and never printed; nothing leaves your computer.",
		Args: cobra.NoArgs,
		RunE: action(func(cmd *cobra.Command, _ []string) error {
			sess, path, err := env.unlockVault(cmd.Context())
			if err != nil {
				return err
			}
			defer sess.Wipe()
			report, err := sess.Audit()
			if err != nil {
				return vaultFailure(err, path)
			}
			if asJSON {
				return render.AuditJSON(env.Streams.Out, report)
			}
			return render.Audit(env.Streams.Out, report)
		}),
	}
	cmd.Flags().BoolVar(&asJSON, flagJSON, false, "print the findings as one JSON object on one line")
	return cmd
}
