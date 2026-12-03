package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"
)

func newLockCommand(d Deps, locator vaultLocator) *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "Lock every unlocked vault and stop the unlock agent; with --vault, lock only that vault",
		Long: "Lock every unlocked vault and stop the unlock agent.\n" +
			"With --vault PATH, lock only that vault and keep the others unlocked; " +
			"SAVE_PWD_VAULT does not narrow it.",
		Args: cobra.NoArgs,
		RunE: action(func(cmd *cobra.Command, _ []string) error {
			if locator.opts.noAgent {
				return noAgentConflict(cmd)
			}
			if cmd.Flag("vault").Changed {
				return lockOne(cmd, d, locator)
			}
			// No agent running is not an error: nothing is unlocked.
			if err := d.Agent.Lock(cmd.Context()); err != nil {
				return fmt.Errorf("could not reach the unlock agent: %w", err)
			}
			return printResult(d.Streams.Out, "All vaults locked.\n")
		}),
	}
}

// lockOne makes the agent forget the --vault vault alone. A vault it does
// not hold, or no agent at all, is already locked.
func lockOne(cmd *cobra.Command, d Deps, locator vaultLocator) error {
	path, err := locator.resolve()
	if err != nil {
		return err
	}
	index, err := agentPath(path)
	if err != nil {
		return fmt.Errorf("resolve vault path: %w", err)
	}
	if err := d.Agent.Forget(cmd.Context(), index); err != nil {
		return fmt.Errorf("could not reach the unlock agent: %w", err)
	}
	return printResult(d.Streams.Out, "Locked vault at %s.\n", path)
}

// newStatusCommand reports whether the vault is unlocked and for how long.
func newStatusCommand(d Deps, locator vaultLocator) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Tell whether the vault is unlocked, and when it locks",
		Long: "Tell whether the unlock agent holds the vault's key, and if so how long until it locks: " +
			"after the idle timeout unless a command uses it, and at the maximum lifetime at the latest.\n" +
			"It asks for no password and does not count as a use.",
		Args: cobra.NoArgs,
		RunE: action(func(cmd *cobra.Command, _ []string) error {
			if locator.opts.noAgent {
				return noAgentConflict(cmd)
			}
			path, err := locator.resolve()
			if err != nil {
				return err
			}
			index, err := agentPath(path)
			if err != nil {
				return fmt.Errorf("resolve vault path: %w", err)
			}
			idleLeft, maxLeft, unlocked, err := d.Agent.Status(cmd.Context(), index)
			if err != nil {
				return fmt.Errorf("could not reach the unlock agent: %w", err)
			}
			if !unlocked {
				return printResult(d.Streams.Out, "Vault at %s is locked.\n", path)
			}
			idle, max := shortDuration(idleLeft.Round(time.Second)), shortDuration(maxLeft.Round(time.Second))
			if idle == max {
				return printResult(d.Streams.Out, "Vault at %s is unlocked; it locks in %s.\n", path, max)
			}
			return printResult(d.Streams.Out, "Vault at %s is unlocked; it locks in %s if unused, in %s at the latest.\n", path, idle, max)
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
