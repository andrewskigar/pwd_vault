package cli

import (
	"context"
	"errors"
	"path/filepath"

	"save_pwd/internal/app"
)

// openVault opens the vault at path for one command: with the agent's key
// when it holds one that opens the vault, else with the master password.
// Errors are already the user-facing vault failures. The returned func wipes
// the session key and the master password; call it when the command no longer
// needs the session, and before printing any secret.
//
// A key that no longer opens the vault (a passwd in another terminal, a
// restored older file) is forgotten, so it is never offered again.
func openVault(ctx context.Context, d Deps, path string, secrets *secretSource) (*app.Session, func(), error) {
	svc := vaultService(d, path)
	if secrets.agentAllowed() {
		sess, err := openWithAgentKey(ctx, d.Agent, svc, path)
		switch {
		case err == nil:
			return sess, sess.Wipe, nil
		case !errors.Is(err, errNoUsableKey):
			return nil, nil, vaultFailure(err, path)
		}
	}
	mp, err := secrets.master()
	if err != nil {
		return nil, nil, err
	}
	sess, err := svc.Open(ctx, app.MasterCredential(mp))
	if err != nil {
		mp.Wipe()
		return nil, nil, vaultFailure(err, path)
	}
	// The session saves with mp, so it is wiped only when the command ends.
	return sess, func() { sess.Wipe(); mp.Wipe() }, nil
}

// errNoUsableKey means the agent gave no key that opens the vault, so the
// command prompts instead.
var errNoUsableKey = errors.New("no usable agent key")

// openWithAgentKey opens the vault with the agent's key for path:
// errNoUsableKey when there is none or it no longer fits, any other error
// (such as a vanished file) as the store reported it. The agent's buffer is
// wiped at once, since the store keeps its own copy.
func openWithAgentKey(ctx context.Context, agent Agent, svc *app.Service, path string) (*app.Session, error) {
	index, err := agentPath(path)
	if err != nil {
		return nil, errNoUsableKey
	}
	key, err := agent.Get(ctx, index)
	if err != nil {
		return nil, errNoUsableKey
	}
	sess, err := svc.Open(ctx, app.KeyCredential(key))
	key.Wipe()
	if errors.Is(err, app.ErrUnlock) {
		// Best effort: the prompt follows either way.
		_ = agent.Forget(ctx, index)
		return nil, errNoUsableKey
	}
	return sess, err
}

// agentPath is the agent's index for the vault at path: absolute, with
// symlinks resolved when the file exists, so every spelling of one vault
// finds the same key and two vaults never share one.
func agentPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return abs, nil
	}
	return resolved, nil
}
