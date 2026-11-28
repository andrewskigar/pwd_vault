package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newLockCommand(d Deps, opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "Lock every unlocked vault and stop the unlock agent",
		Args:  cobra.NoArgs,
		RunE: action(func(cmd *cobra.Command, _ []string) error {
			if opts.noAgent {
				return noAgentConflict(cmd)
			}
			// No agent running is not an error: nothing is unlocked.
			if err := d.Agent.Lock(cmd.Context()); err != nil {
				return fmt.Errorf("could not reach the unlock agent: %w", err)
			}
			if _, err := fmt.Fprintln(d.Streams.Out, "All vaults locked."); err != nil {
				return fmt.Errorf("write result: %w", err)
			}
			return nil
		}),
	}
}

// newAgentCommand is the hidden subcommand unlock starts in the background:
// it runs the agent until the agent stops itself. It prints nothing on
// success.
func newAgentCommand(d Deps) *cobra.Command {
	return &cobra.Command{
		Use:    "agent",
		Short:  "Run the unlock agent (started by unlock)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: action(func(cmd *cobra.Command, _ []string) error {
			return d.ServeAgent(cmd.Context())
		}),
	}
}
