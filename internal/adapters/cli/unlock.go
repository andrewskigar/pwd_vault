package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"nook/internal/adapters/cli/render"
	"nook/internal/app"
)

const (
	flagNoAgent = "no-agent"
	flagIdle    = "idle"
	flagMax     = "max"

	defaultIdle = 15 * time.Minute
	defaultMax  = 8 * time.Hour
)

// unlockTimeouts are how long the agent keeps the vault key: idle without a
// command, and max at the latest.
type unlockTimeouts struct {
	idle time.Duration
	max  time.Duration
}

func newUnlockCommand(env *commandEnv) *cobra.Command {
	var timeouts unlockTimeouts
	cmd := &cobra.Command{
		Use:   "unlock",
		Short: "Unlock the vault for a while, so commands need no master password",
		Args:  cobra.NoArgs,
		RunE: action(func(cmd *cobra.Command, _ []string) error {
			if env.opts.noAgent {
				return noAgentConflict(cmd)
			}
			if err := timeouts.check(); err != nil {
				return usageError{err: err}
			}
			path, err := env.vaultPath()
			if err != nil {
				return err
			}
			// unlock reads the master password even with --password-stdin:
			// handing the key to the agent is the whole command.
			sess, mp, err := env.openWithMasterPassword(cmd.Context(), path)
			if err != nil {
				return err
			}
			mp.Wipe()
			defer sess.Wipe()
			return handKeyToAgent(cmd.Context(), env, path, sess, timeouts)
		}),
	}
	cmd.Flags().DurationVar(&timeouts.idle, flagIdle, defaultIdle,
		"lock again after this long without a command, e.g. 30m; at most "+render.ShortDuration(app.MaxUnlockIdle))
	cmd.Flags().DurationVar(&timeouts.max, flagMax, defaultMax,
		"lock again this long after unlocking at the latest, e.g. 2h; at most "+render.ShortDuration(app.MaxUnlockLifetime))
	return cmd
}

// check validates the timeouts before any prompt or file access.
func (t unlockTimeouts) check() error {
	switch {
	case t.idle <= 0 || t.idle > app.MaxUnlockIdle:
		return fmt.Errorf("--%s must be greater than 0 and at most %s", flagIdle, render.ShortDuration(app.MaxUnlockIdle))
	case t.max <= 0 || t.max > app.MaxUnlockLifetime:
		return fmt.Errorf("--%s must be greater than 0 and at most %s", flagMax, render.ShortDuration(app.MaxUnlockLifetime))
	case t.idle > t.max:
		return fmt.Errorf("--%s must not be greater than --%s", flagIdle, flagMax)
	}
	return nil
}

// handKeyToAgent gives the agent its own copy of the session's vault key.
func handKeyToAgent(ctx context.Context, env *commandEnv, path string, sess *app.Session, timeouts unlockTimeouts) error {
	index, err := env.agentIndex(path)
	if err != nil {
		return err
	}
	if err := env.Agent.Put(ctx, index, sess.VaultKey(), timeouts.idle, timeouts.max); err != nil {
		return fmt.Errorf("could not start or reach the unlock agent: %w", err)
	}
	return printResult(env.Streams.Out, "Unlocked vault at %s; it locks after %s idle or %s at most.\n",
		path, render.ShortDuration(timeouts.idle), render.ShortDuration(timeouts.max))
}

// noAgentConflict is the usage error for --no-agent on a command that exists
// only to talk to the agent.
func noAgentConflict(cmd *cobra.Command) error {
	return usageError{err: fmt.Errorf("--%s cannot be used with %s", flagNoAgent, cmd.Name())}
}
