package cli

import (
	"errors"
	"strings"

	"github.com/spf13/cobra"

	"nook/internal/app"
	"nook/internal/domain"
)

// errNoPromptInCompletion stops Unlock from asking: completion runs inside
// the shell, with no terminal to type a master password into.
var errNoPromptInCompletion = errors.New("completion never prompts")

// entryNameCompletion completes an entry name as the first argument, from the
// vault the agent holds the key of. Without a usable key (locked, no agent,
// --no-agent, --password-stdin) it offers nothing rather than prompt. Names
// are matched by prefix, ignoring case.
func entryNameCompletion(env *commandEnv) cobra.CompletionFunc {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
		const directive = cobra.ShellCompDirectiveNoFileComp
		if len(args) != 0 || !env.secrets.agentAllowed() {
			return nil, directive
		}
		path, err := env.vaultPath()
		if err != nil {
			return nil, directive
		}
		index, err := agentPath(path)
		if err != nil {
			return nil, directive
		}
		// No exposure warning here: stderr would land in the user's prompt.
		svc := app.NewService(env.NewStore(path), env.Clock)
		sess, err := svc.Unlock(cmd.Context(), env.Agent, index, func() (app.MasterPassword, error) {
			return app.MasterPassword{}, errNoPromptInCompletion
		})
		if err != nil {
			return nil, directive
		}
		defer sess.Wipe()
		prefix := domain.Fold(toComplete)
		var names []cobra.Completion
		for _, e := range sess.List(app.ListFilter{}) {
			if strings.HasPrefix(e.Name().Key(), prefix) {
				names = append(names, e.Name().String())
			}
		}
		return names, directive
	}
}
