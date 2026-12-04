package cli

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"nook/internal/adapters/cli/render"
	"nook/internal/app"
	"nook/internal/domain"
)

const (
	flagExpiring = "expiring"
	// maxExpiringDays keeps --expiring to a sensible horizon: 100 years.
	maxExpiringDays = 36500
)

type listOptions struct {
	kind     string
	json     bool
	expiring int
}

func newListCommand(env *commandEnv) *cobra.Command {
	var opts listOptions
	cmd := &cobra.Command{
		Use:   "list [query]",
		Short: "List entries as a table, optionally only those whose name, username or URL contains query; passwords are never shown",
		Args:  cobra.MaximumNArgs(1),
		RunE: action(func(cmd *cobra.Command, args []string) error {
			filter, err := opts.filter(cmd.Flags(), env.today())
			if err != nil {
				return usageError{err: err}
			}
			if len(args) == 1 {
				filter.Query = args[0]
			}
			sess, _, err := env.unlockVault(cmd.Context())
			if err != nil {
				return err
			}
			entries := sess.List(filter)
			sess.Wipe()
			if opts.json {
				return render.EntriesJSON(env.Streams.Out, entries)
			}
			return env.view().List(env.Streams.Out, env.Streams.Err, entries)
		}),
	}
	cmd.Flags().StringVar(&opts.kind, flagKind, "", "only list entries of this kind: site, card, note or other")
	cmd.Flags().BoolVar(&opts.json, flagJSON, false,
		"print the entries as one JSON array ([] when none), without passwords or notes")
	cmd.Flags().IntVar(&opts.expiring, flagExpiring, 0,
		"only list entries that expire within this many days, expired ones included (0: expired or expiring today)")
	return cmd
}

// filter converts --kind and --expiring before any prompt or file access. An
// empty --kind lists every kind; --expiring, when given, keeps the entries
// whose expiry date is at most that many days after today.
func (o listOptions) filter(fs *pflag.FlagSet, today domain.Date) (app.ListFilter, error) {
	var f app.ListFilter
	if o.kind != "" {
		kind, err := domain.ParseKind(o.kind)
		if err != nil {
			return app.ListFilter{}, err
		}
		f.Kind = kind
	}
	if fs.Changed(flagExpiring) {
		if o.expiring < 0 || o.expiring > maxExpiringDays {
			return app.ListFilter{}, fmt.Errorf("--%s must be 0 to %d days", flagExpiring, maxExpiringDays)
		}
		f.ExpiresBy = today.AddDays(o.expiring)
	}
	return f, nil
}
