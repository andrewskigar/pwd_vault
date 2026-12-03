package cli

import (
	"fmt"
	"path/filepath"
)

const (
	envVault         = "NOOK_VAULT"
	defaultVaultDir  = "nook"
	defaultVaultFile = "vault.db"
)

// vaultLocator resolves the vault path as --vault > NOOK_VAULT > the user
// config dir default. Only vault commands use it, so generate never touches
// the environment or the config dir.
type vaultLocator struct {
	opts      *rootOptions
	lookupEnv func(key string) (string, bool)
	configDir func() (string, error)
}

func (l vaultLocator) resolve() (string, error) {
	if l.opts.vaultPath != "" {
		return l.opts.vaultPath, nil
	}
	// An empty NOOK_VAULT counts as unset, so `NOOK_VAULT= nook`
	// falls back to the default instead of failing on an empty path.
	if p, ok := l.lookupEnv(envVault); ok && p != "" {
		return p, nil
	}
	dir, err := l.configDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine the default vault location (%w); use --vault PATH or set %s", err, envVault)
	}
	return filepath.Join(dir, defaultVaultDir, defaultVaultFile), nil
}
