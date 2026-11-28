package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"save_pwd/internal/app"
)

const (
	flagNoAgent = "no-agent"
	flagIdle    = "idle"
	flagMax     = "max"

	defaultIdle = 15 * time.Minute
	defaultMax  = 8 * time.Hour
	maxIdle     = 8 * time.Hour
	maxLifetime = 24 * time.Hour
)

// legacyReporter is the optional store capability unlock asks after opening:
// Legacy is true only after a successful Load of a format 1 vault, which a
// vault key cannot open until it is saved once as format 2.
type legacyReporter interface{ Legacy() bool }

type unlockOptions struct {
	idle time.Duration
	max  time.Duration
}

func newUnlockCommand(d Deps, locator vaultLocator, secrets *secretSource) *cobra.Command {
	var opts unlockOptions
	cmd := &cobra.Command{
		Use:   "unlock",
		Short: "Unlock the vault for a while, so commands need no master password",
		Args:  cobra.NoArgs,
		RunE: action(func(cmd *cobra.Command, _ []string) error {
			if secrets.opts.noAgent {
				return noAgentConflict(cmd)
			}
			if err := opts.check(); err != nil {
				return usageError{err: err}
			}
			path, err := locator.resolve()
			if err != nil {
				return err
			}
			// unlock reads the master password even with --password-stdin:
			// handing the key to the agent is the whole command.
			mp, err := secrets.master()
			if err != nil {
				return err
			}
			defer mp.Wipe()
			return runUnlock(cmd.Context(), d, path, mp, opts)
		}),
	}
	cmd.Flags().DurationVar(&opts.idle, flagIdle, defaultIdle,
		"lock again after this long without a command, e.g. 30m; at most 8h")
	cmd.Flags().DurationVar(&opts.max, flagMax, defaultMax,
		"lock again this long after unlocking at the latest, e.g. 2h; at most 24h")
	return cmd
}

// check validates the timeouts before any prompt or file access.
func (o unlockOptions) check() error {
	switch {
	case o.idle <= 0 || o.idle > maxIdle:
		return fmt.Errorf("--%s must be greater than 0 and at most 8h", flagIdle)
	case o.max <= 0 || o.max > maxLifetime:
		return fmt.Errorf("--%s must be greater than 0 and at most 24h", flagMax)
	case o.idle > o.max:
		return fmt.Errorf("--%s must not be greater than --%s", flagIdle, flagMax)
	}
	return nil
}

// runUnlock opens the vault with mp, upgrades a format 1 file so the key can
// open it, and hands the vault key to the agent. The session key is wiped
// when it returns; the agent keeps its own copy.
func runUnlock(ctx context.Context, d Deps, path string, mp app.MasterPassword, opts unlockOptions) error {
	store := d.NewStore(path)
	sess, err := warnedService(d, store, path).Open(ctx, app.MasterCredential(mp))
	if err != nil {
		return vaultFailure(err, path)
	}
	defer sess.Wipe()
	if err := upgradeLegacy(ctx, d.Streams.Err, store, sess, path); err != nil {
		return err
	}
	index, err := agentPath(path)
	if err != nil {
		return fmt.Errorf("resolve vault path: %w", err)
	}
	if err := d.Agent.Put(ctx, index, sess.VaultKey(), opts.idle, opts.max); err != nil {
		return fmt.Errorf("could not start or reach the unlock agent: %w", err)
	}
	if _, err := fmt.Fprintf(d.Streams.Out, "Unlocked vault at %s; it locks after %s idle or %s at most.\n",
		path, shortDuration(opts.idle), shortDuration(opts.max)); err != nil {
		return fmt.Errorf("write result: %w", err)
	}
	return nil
}

// upgradeLegacy rewrites a format 1 vault as format 2 and says so on w. A
// format 1 file has no vault key, so the key unlock hands over could never
// open it otherwise. The upgrade stays in place even if the agent then fails.
func upgradeLegacy(ctx context.Context, w io.Writer, store app.VaultStore, sess *app.Session, path string) error {
	reporter, ok := store.(legacyReporter)
	if !ok || !reporter.Legacy() {
		return nil
	}
	if err := sess.Rewrite(ctx); err != nil {
		return vaultFailure(err, path)
	}
	fmt.Fprintf(w, "%s: note: upgraded vault at %s to format 2; older save_pwd versions cannot open it\n", programName, path)
	return nil
}

// shortDuration prints d without zero units: 15m, 8h, 1h30m, 45s, where
// time.Duration.String would print 15m0s and 8h0m0s.
func shortDuration(d time.Duration) string {
	var b strings.Builder
	if h := d / time.Hour; h > 0 {
		fmt.Fprintf(&b, "%dh", h)
		d -= h * time.Hour
	}
	if m := d / time.Minute; m > 0 {
		fmt.Fprintf(&b, "%dm", m)
		d -= m * time.Minute
	}
	if d > 0 || b.Len() == 0 {
		b.WriteString(d.String())
	}
	return b.String()
}

// noAgentConflict is the usage error for --no-agent on a command that exists
// only to talk to the agent.
func noAgentConflict(cmd *cobra.Command) error {
	return usageError{err: fmt.Errorf("--%s cannot be used with %s", flagNoAgent, cmd.Name())}
}
