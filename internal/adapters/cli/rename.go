package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"nook/internal/app"
	"nook/internal/domain"
)

func newRenameCommand(env *commandEnv) *cobra.Command {
	return &cobra.Command{
		Use:   "rename <name> <new-name>",
		Short: "Rename an entry, keeping its password and every other field",
		Args:  cobra.ExactArgs(2),
		RunE: action(func(cmd *cobra.Command, args []string) error {
			from, err := parseNameArg(args[0])
			if err != nil {
				return err
			}
			to, err := domain.NewName(args[1])
			if err != nil {
				return usageError{err: fmt.Errorf("new %w", err)}
			}
			sess, path, err := env.unlockVault(cmd.Context())
			if err != nil {
				return err
			}
			defer sess.Wipe()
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
			return printResult(env.Streams.Out, "Renamed %q to %q\n", current.Name().String(), e.Name().String())
		}),
	}
}
