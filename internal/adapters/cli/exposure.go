package cli

import (
	"context"
	"fmt"
	"io"

	"save_pwd/internal/app"
	"save_pwd/internal/domain"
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
	if err == nil {
		warnIfExposed(s.warn, s.VaultStore, s.path)
	}
	return v, key, err
}

// vaultService is the service every command that unlocks the vault uses.
func vaultService(d Deps, path string) *app.Service {
	return warnedService(d, d.NewStore(path), path)
}

// warnedService serves store, which is at path, behind the exposure warning;
// unlock passes its own store so it can still ask it for capabilities.
func warnedService(d Deps, store app.VaultStore, path string) *app.Service {
	return app.NewService(warningStore{VaultStore: store, warn: d.Streams.Err, path: path}, d.Clock)
}

// warnIfExposed prints the platform's exposure warning for path to w when
// store implements exposureReporter and reports true. A failed write is
// ignored, like warnIfWeak.
func warnIfExposed(w io.Writer, store app.VaultStore, path string) {
	reporter, ok := store.(exposureReporter)
	if !ok || !reporter.Exposed() {
		return
	}
	fmt.Fprintln(w, exposureWarning(path))
}
