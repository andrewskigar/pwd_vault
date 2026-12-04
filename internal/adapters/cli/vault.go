package cli

import (
	"context"
	"fmt"
	"path/filepath"

	"nook/internal/adapters/cli/render"
	"nook/internal/app"
	"nook/internal/domain"
)

const (
	flagVault        = "vault"
	envVault         = "NOOK_VAULT"
	defaultVaultDir  = "nook"
	defaultVaultFile = "vault.db"
)

// commandEnv is what every command runs with: the ports, the persistent
// flags, and the one stdin reader a whole invocation shares.
type commandEnv struct {
	Deps
	opts    *rootOptions
	secrets *secretSource
}

func newCommandEnv(d Deps, opts *rootOptions) *commandEnv {
	return &commandEnv{
		Deps: d,
		opts: opts,
		secrets: &secretSource{
			opts: opts, prompter: d.Prompter, lines: newLineReader(d.Streams.In),
			lookupEnv: d.LookupEnv, readFile: d.ReadFile, writePrivate: d.WritePrivate, random: d.Random,
		},
	}
}

// vaultPath resolves the vault as --vault > NOOK_VAULT > the user config dir
// default. Only vault commands call it, so generate never touches the
// environment or the config dir.
func (env *commandEnv) vaultPath() (string, error) {
	if env.opts.vaultPath != "" {
		return env.opts.vaultPath, nil
	}
	// An empty NOOK_VAULT counts as unset, so `NOOK_VAULT= nook` falls back
	// to the default instead of failing on an empty path.
	if p, ok := env.LookupEnv(envVault); ok && p != "" {
		return p, nil
	}
	dir, err := env.ConfigDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine the default vault location (%w); use --vault PATH or set %s", err, envVault)
	}
	return filepath.Join(dir, defaultVaultDir, defaultVaultFile), nil
}

// unlockVault resolves the vault and opens it through Service.Unlock, which
// owns the policy: the agent's key when it holds one that opens the vault (a
// stale one is forgotten), else the master password. The caller wipes the
// session once it no longer needs it, and before printing any secret.
func (env *commandEnv) unlockVault(ctx context.Context) (*app.Session, string, error) {
	path, err := env.vaultPath()
	if err != nil {
		return nil, "", err
	}
	var cache app.KeyCache
	var index string
	if env.secrets.agentAllowed() {
		// A path that cannot be made absolute just misses the cache.
		if i, err := agentPath(path); err == nil {
			cache, index = env.Agent, i
		}
	}
	sess, err := env.service(path).Unlock(ctx, cache, index, env.secrets.master)
	if err != nil {
		return nil, "", vaultFailure(err, path)
	}
	return sess, path, nil
}

// openWithMasterPassword opens the vault at path with the master password
// only, never the agent's key: for commands where holding the key must not
// be enough (passwd, export) or whose point is to hand it over (unlock). The
// caller wipes both the session and the master password.
func (env *commandEnv) openWithMasterPassword(ctx context.Context, path string) (*app.Session, app.MasterPassword, error) {
	mp, err := env.secrets.master()
	if err != nil {
		return nil, app.MasterPassword{}, err
	}
	sess, err := env.service(path).Open(ctx, app.MasterCredential(mp))
	if err != nil {
		mp.Wipe()
		return nil, app.MasterPassword{}, vaultFailure(err, path)
	}
	return sess, mp, nil
}

// service is the use-case service for the vault at path, its store behind the
// exposure warning.
func (env *commandEnv) service(path string) *app.Service {
	return app.NewService(warningStore{VaultStore: env.NewStore(path), warn: env.Streams.Err, path: path}, env.Clock)
}

// agentIndex is agentPath for commands that cannot work without it.
func (env *commandEnv) agentIndex(path string) (string, error) {
	index, err := agentPath(path)
	if err != nil {
		return "", fmt.Errorf("resolve vault path: %w", err)
	}
	return index, nil
}

// view is how this invocation shows entries: pretty on a terminal, plain
// anywhere else.
func (env *commandEnv) view() render.View { return render.NewView(env.Pretty, env.Clock()) }

// today is the clock's local day, which expiry dates are measured against.
func (env *commandEnv) today() domain.Date { return domain.DateOf(env.Clock()) }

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
