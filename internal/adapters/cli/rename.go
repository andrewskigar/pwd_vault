package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

func newRenameCommand(d Deps, locator vaultLocator, secrets *secretSource) *cobra.Command {
	return &cobra.Command{
		Use:   "rename <name> <new-name>",
		Short: "Rename an entry, keeping its password and every other field",
		Args:  cobra.ExactArgs(2),
		RunE: action(func(cmd *cobra.Command, args []string) error {
			from, err := domain.NewName(args[0])
			if err != nil {
				return usageError{err: err}
			}
			to, err := domain.NewName(args[1])
			if err != nil {
				return usageError{err: fmt.Errorf("new %w", err)}
			}
			path, err := locator.resolve()
			if err != nil {
				return err
			}
			sess, wipe, err := openVault(cmd.Context(), d, path, secrets)
			if err != nil {
				return err
			}
			defer wipe()
			current, err := findEntry(sess, path, from)
			if err != nil {
				return err
			}
			e, err := sess.Rename(cmd.Context(), from, to)
			switch {
			case errors.Is(err, app.ErrNoChanges):
				return usageError{err: fmt.Errorf("entry is already named %q", current.Name().String())}
			case err != nil:
				return entryFailure(err, path, to)
			}
			return printResult(d.Streams.Out, "Renamed %q to %q\n", current.Name().String(), e.Name().String())
		}),
	}
}
