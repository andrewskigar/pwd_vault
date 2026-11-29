package cli

import (
	"context"
	"path/filepath"

	"save_pwd/internal/app"
)

// openVault opens the vault at path for one command through Service.Unlock,
// which owns the policy: the agent's key when it holds one that opens the
// vault (a stale one is forgotten), else the master password. The CLI only
// decides whether the agent may be asked and under which index. Errors are
// already the user-facing vault failures. The returned func wipes the session
// key and the master password; call it when the command no longer needs the
// session, and before printing any secret.
func openVault(ctx context.Context, d Deps, path string, secrets *secretSource) (*app.Session, func(), error) {
	var cache app.KeyCache
	var index string
	if secrets.agentAllowed() {
		// A path that cannot be made absolute just misses the cache.
		if i, err := agentPath(path); err == nil {
			cache, index = d.Agent, i
		}
	}
	sess, err := vaultService(d, path).Unlock(ctx, cache, index, secrets.master)
	if err != nil {
		return nil, nil, vaultFailure(err, path)
	}
	return sess, sess.Wipe, nil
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
