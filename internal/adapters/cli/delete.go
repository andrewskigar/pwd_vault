package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
)

var errDeleteAborted = errors.New("deletion aborted")

func newDeleteCommand(env *commandEnv) *cobra.Command {
	var skipConfirmation bool
	cmd := &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete an entry after a y/N confirmation, or at once with --yes",
		Args:  cobra.ExactArgs(1),
		RunE: action(func(cmd *cobra.Command, args []string) error {
			name, err := parseNameArg(args[0])
			if err != nil {
				return err
			}
			// Unlocking and finding the entry first means a wrong password or
			// a typo in the name fails before the user is asked to confirm
			// anything. One session serves the whole command: one Load, and
			// one Save if confirmed.
			sess, path, err := env.unlockVault(cmd.Context())
			if err != nil {
				return err
			}
			defer sess.Wipe()
			e, err := findEntry(sess, path, name)
			if err != nil {
				return err
			}
			stored := e.Name().String()
			if !skipConfirmation {
				if err := confirmDeletion(cmd.Context(), env.Streams.Err, env.secrets, stored); err != nil {
					return err
				}
			}
			if err := sess.Delete(cmd.Context(), name); err != nil {
				return entryFailure(err, path, name)
			}
			return printResult(env.Streams.Out, "Deleted %q\n", stored)
		}),
	}
	cmd.Flags().BoolVar(&skipConfirmation, "yes", false, "delete without asking for confirmation")
	return cmd
}

// confirmDeletion asks on stderr, so stdout stays clean for scripts, and
// returns errDeleteAborted for anything but an explicit yes, including EOF.
// The cooked-mode read cannot see a Ctrl+C, so a context cancelled while the
// user typed wins over the answer and nothing is deleted.
func confirmDeletion(ctx context.Context, w io.Writer, secrets *secretSource, name string) error {
	if _, err := fmt.Fprintf(w, "Delete entry %q? [y/N] ", name); err != nil {
		return fmt.Errorf("write confirmation question: %w", err)
	}
	answer, err := secrets.answer()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !isYes(answer) {
		return errDeleteAborted
	}
	return nil
}

func isYes(answer string) bool {
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return true
	}
	return false
}
