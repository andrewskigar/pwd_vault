package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"nook/internal/adapters/cli/render"
)

func newLockCommand(env *commandEnv) *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "Lock every unlocked vault and stop the unlock agent; with --vault, lock only that vault",
		Long: "Lock every unlocked vault and stop the unlock agent.\n" +
			"With --vault PATH, lock only that vault and keep the others unlocked; " +
			"NOOK_VAULT does not narrow it.",
		Args: cobra.NoArgs,
		RunE: action(func(cmd *cobra.Command, _ []string) error {
			if env.opts.noAgent {
				return noAgentConflict(cmd)
			}
			if cmd.Flag(flagVault).Changed {
				return lockOneVault(cmd, env)
			}
			// No agent running is not an error: nothing is unlocked.
			if err := env.Agent.Lock(cmd.Context()); err != nil {
				return agentUnreachable(err)
			}
			return printResult(env.Streams.Out, "All vaults locked.\n")
		}),
	}
}

// lockOneVault makes the agent forget the --vault vault alone. A vault it
// does not hold, or no agent at all, is already locked.
func lockOneVault(cmd *cobra.Command, env *commandEnv) error {
	path, err := env.vaultPath()
	if err != nil {
		return err
	}
	index, err := env.agentIndex(path)
	if err != nil {
		return err
	}
	if err := env.Agent.Forget(cmd.Context(), index); err != nil {
		return agentUnreachable(err)
	}
	return printResult(env.Streams.Out, "Locked vault at %s.\n", path)
}

func newStatusCommand(env *commandEnv) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Tell whether the vault is unlocked, and when it locks",
		Long: "Tell whether the unlock agent holds the vault's key, and if so how long until it locks: " +
			"after the idle timeout unless a command uses it, and at the maximum lifetime at the latest.\n" +
			"It asks for no password and does not count as a use.",
		Args: cobra.NoArgs,
		RunE: action(func(cmd *cobra.Command, _ []string) error {
			if env.opts.noAgent {
				return noAgentConflict(cmd)
			}
			path, err := env.vaultPath()
			if err != nil {
				return err
			}
			index, err := env.agentIndex(path)
			if err != nil {
				return err
			}
			idleLeft, maxLeft, unlocked, err := env.Agent.Status(cmd.Context(), index)
			if err != nil {
				return agentUnreachable(err)
			}
			if !unlocked {
				return printResult(env.Streams.Out, "Vault at %s is locked.\n", path)
			}
			idle, max := roundedDuration(idleLeft), roundedDuration(maxLeft)
			if idle == max {
				return printResult(env.Streams.Out, "Vault at %s is unlocked; it locks in %s.\n", path, max)
			}
			return printResult(env.Streams.Out, "Vault at %s is unlocked; it locks in %s if unused, in %s at the latest.\n", path, idle, max)
		}),
	}
}

// newAgentCommand is the hidden subcommand unlock starts in the background:
// it runs the agent until the agent stops itself. It prints nothing on
// success.
func newAgentCommand(env *commandEnv) *cobra.Command {
	return &cobra.Command{
		Use:    "agent",
		Short:  "Run the unlock agent (started by unlock)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: action(func(cmd *cobra.Command, _ []string) error {
			return env.ServeAgent(cmd.Context())
		}),
	}
}

func agentUnreachable(err error) error {
	return fmt.Errorf("could not reach the unlock agent: %w", err)
}

func roundedDuration(d time.Duration) string { return render.ShortDuration(d.Round(time.Second)) }
