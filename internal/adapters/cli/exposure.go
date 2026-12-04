package cli

import (
	"context"
	"io"

	"nook/internal/app"
	"nook/internal/domain"
)

// exposureReporter is the optional store capability the CLI asks after an
// unlock: Exposed is true only after a successful Load of a vault file that
// other accounts can read.
type exposureReporter interface{ Exposed() bool }

// warningStore wraps a vault store so every successful Load prints the
// exposure warning, whichever command unlocked the vault. The warning comes
// right after the unlock, before any not-found error or prompt that follows.
type warningStore struct {
	app.VaultStore
	warn io.Writer
	path string
}

func (s warningStore) Load(ctx context.Context, c app.Credential) (domain.Vault, app.VaultKey, error) {
	v, key, err := s.VaultStore.Load(ctx, c)
	if reporter, ok := s.VaultStore.(exposureReporter); err == nil && ok && reporter.Exposed() {
		warnf(s.warn, "%s", exposureWarning(s.path))
	}
	return v, key, err
}
