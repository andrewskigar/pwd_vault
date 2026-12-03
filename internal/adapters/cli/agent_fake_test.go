package cli_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"save_pwd/internal/adapters/encfile"
	"save_pwd/internal/app"
)

// errNoFakeKey is what fakeAgent.Get returns for a vault it holds no key for.
var errNoFakeKey = errors.New("fake agent holds no key for this vault")

// agentOp names a cli.Agent method in the fake's call log.
type agentOp string

const (
	opPut    agentOp = "Put"
	opGet    agentOp = "Get"
	opForget agentOp = "Forget"
	opLock   agentOp = "Lock"
	opStatus agentOp = "Status"
)

// agentCall is one call the CLI made on the fake agent. idle and max are set
// only for Put.
type agentCall struct {
	op   agentOp
	path string
	idle time.Duration
	max  time.Duration
}

// fakeAgent is an in-memory cli.Agent: a map from vault path to key bytes.
// Every call is recorded; errs[op], when set, fails that op without touching
// the map. Get hands out a new buffer each time and keeps it in handedOut, so
// a test can check that the CLI wiped every one.
type fakeAgent struct {
	keys map[string][]byte
	// left is what Status answers for a held key: idle and max time left.
	left      map[string][2]time.Duration
	calls     []agentCall
	errs      map[agentOp]error
	handedOut [][]byte
}

func newFakeAgent() *fakeAgent {
	return &fakeAgent{keys: map[string][]byte{}, left: map[string][2]time.Duration{}, errs: map[agentOp]error{}}
}

func (a *fakeAgent) Put(_ context.Context, vault string, key app.VaultKey, idle, max time.Duration) error {
	a.calls = append(a.calls, agentCall{op: opPut, path: vault, idle: idle, max: max})
	if err := a.errs[opPut]; err != nil {
		return err
	}
	a.keys[vault] = bytes.Clone(key.Bytes())
	return nil
}

func (a *fakeAgent) Get(_ context.Context, vault string) (app.VaultKey, error) {
	a.calls = append(a.calls, agentCall{op: opGet, path: vault})
	if err := a.errs[opGet]; err != nil {
		return app.VaultKey{}, err
	}
	held, ok := a.keys[vault]
	if !ok {
		return app.VaultKey{}, errNoFakeKey
	}
	buf := bytes.Clone(held)
	a.handedOut = append(a.handedOut, buf)
	return app.NewVaultKey(buf)
}

func (a *fakeAgent) Forget(_ context.Context, vault string) error {
	a.calls = append(a.calls, agentCall{op: opForget, path: vault})
	if err := a.errs[opForget]; err != nil {
		return err
	}
	delete(a.keys, vault)
	return nil
}

func (a *fakeAgent) Lock(context.Context) error {
	a.calls = append(a.calls, agentCall{op: opLock})
	if err := a.errs[opLock]; err != nil {
		return err
	}
	clear(a.keys)
	return nil
}

// Status answers left[vault] for a held key, 15m and 8h when left has none.
func (a *fakeAgent) Status(_ context.Context, vault string) (time.Duration, time.Duration, bool, error) {
	a.calls = append(a.calls, agentCall{op: opStatus, path: vault})
	if err := a.errs[opStatus]; err != nil {
		return 0, 0, false, err
	}
	if _, ok := a.keys[vault]; !ok {
		return 0, 0, false, nil
	}
	if l, ok := a.left[vault]; ok {
		return l[0], l[1], true, nil
	}
	return 15 * time.Minute, 8 * time.Hour, true, nil
}

// hold makes the fake hold key for vault, as an earlier unlock would have.
func (a *fakeAgent) hold(vault string, key []byte) {
	a.keys[vault] = bytes.Clone(key)
}

func assertAgentCalls(t *testing.T, a *fakeAgent, want ...agentCall) {
	t.Helper()
	if !slices.Equal(a.calls, want) {
		t.Fatalf("agent calls = %+v, want %+v", a.calls, want)
	}
}

// assertHandedOutWiped checks every key buffer Get handed to the CLI.
func assertHandedOutWiped(t *testing.T, a *fakeAgent) {
	t.Helper()
	for i, b := range a.handedOut {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("agent key %d handed out by Get was not wiped", i)
		}
	}
}

// agentIndex is the path the agent should key vault by: absolute, with
// symlinks (and, on Windows, short names) resolved by the OS.
func agentIndex(t *testing.T, vault string) string {
	t.Helper()
	abs, err := filepath.Abs(vault)
	if err != nil {
		t.Fatalf("abs %s: %v", vault, err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return abs
	}
	return resolved
}

// vaultKeyOf opens vault with the master password, independently of the CLI,
// and returns a copy of its vault key.
func vaultKeyOf(t *testing.T, vault string) []byte {
	t.Helper()
	_, key, err := encfile.New(vault, cheapParams).Load(t.Context(), app.MasterCredential(app.NewMasterPassword([]byte(masterPassword))))
	if err != nil {
		t.Fatalf("load %s with the master password: %v", vault, err)
	}
	defer key.Wipe()
	return bytes.Clone(key.Bytes())
}

// opensWithKey reports whether key opens vault through encfile directly, and
// the error when it does not.
func opensWithKey(t *testing.T, vault string, key []byte) error {
	t.Helper()
	k, err := app.NewVaultKey(bytes.Clone(key))
	if err != nil {
		t.Fatalf("vault key: %v", err)
	}
	_, loaded, err := encfile.New(vault, cheapParams).Load(t.Context(), app.KeyCredential(k))
	if err == nil {
		loaded.Wipe()
	}
	return err
}

func randomKey(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, app.VaultKeySize)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("random key: %v", err)
	}
	return b
}

// unlockedHarness is a vault harness whose fake agent already holds vault's
// key, with no prompt scripted beyond secrets.
func unlockedHarness(t *testing.T, vault string, secrets ...string) vaultHarness {
	t.Helper()
	h := newVaultHarness(t, secrets...)
	h.agent.hold(agentIndex(t, vault), vaultKeyOf(t, vault))
	return h
}
