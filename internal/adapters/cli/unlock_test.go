package cli_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func unlockedLine(path, idle, max string) string {
	return "Unlocked vault at " + path + "; it locks after " + idle + " idle or " + max + " at most.\n"
}

func upgradeNote(path string) string {
	return "save_pwd: note: upgraded vault at " + path + " to format 2; older save_pwd versions cannot open it\n"
}

// putCall is the Put the CLI should make for vault.
func putCall(t *testing.T, vault string, idle, max time.Duration) agentCall {
	t.Helper()
	return agentCall{op: opPut, path: agentIndex(t, vault), idle: idle, max: max}
}

// putKey returns the key bytes the fake received for vault.
func putKey(t *testing.T, a *fakeAgent, vault string) []byte {
	t.Helper()
	key, ok := a.keys[agentIndex(t, vault)]
	if !ok {
		t.Fatalf("the agent holds no key for %s (calls %+v)", vault, a.calls)
	}
	return key
}

// formatVersion reads the big-endian format version at offset 8.
func formatVersion(t *testing.T, path string) int {
	t.Helper()
	raw := readFile(t, path)
	return int(raw[8])<<8 | int(raw[9])
}

// v1FixtureVault copies the committed format 1 vault (base-commit code,
// cheapParams, masterPassword, the github entry) into a temp dir.
func v1FixtureVault(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "v1_vault.db"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	path := filepath.Join(t.TempDir(), "v1.db")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("copy fixture: %v", err)
	}
	return path
}

// untouchedStdin fails the test on any read: usage errors must come before
// stdin is read.
type untouchedStdin struct{ t *testing.T }

func (r untouchedStdin) Read([]byte) (int, error) {
	r.t.Error("stdin was read")
	return 0, errors.New("stdin must not be read")
}

func TestUnlockPromptedPutsTheVaultKeyWithDefaultTimeouts(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	before := readFile(t, path)
	h := newVaultHarness(t, masterPassword)

	code := h.run(t, "--vault", path, "unlock")

	assertExit(t, h, code, 0)
	if got, want := h.stdout.String(), unlockedLine(path, "15m", "8h"); got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if got := h.stderr.String(); got != "" {
		t.Fatalf("stderr = %q, want empty (no upgrade note on a v2 vault)", got)
	}
	assertPrompts(t, h, "Master password: ")
	assertAgentCalls(t, h.agent, putCall(t, path, 15*time.Minute, 8*time.Hour))
	if err := opensWithKey(t, path, putKey(t, h.agent, path)); err != nil {
		t.Fatalf("the put key does not open the vault: %v", err)
	}
	assertUnchanged(t, path, before)
	assertPromptedSecretsWiped(t, h)
}

func TestUnlockWithPasswordStdinReadsLineOne(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t).withStdin(masterPassword + "\nnot the password\n")

	code := h.run(t, "--password-stdin", "--vault", path, "unlock")

	assertExit(t, h, code, 0)
	if got, want := h.stdout.String(), unlockedLine(path, "15m", "8h"); got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	assertPrompts(t, h)
	assertAgentCalls(t, h.agent, putCall(t, path, 15*time.Minute, 8*time.Hour))
	if err := opensWithKey(t, path, putKey(t, h.agent, path)); err != nil {
		t.Fatalf("the put key does not open the vault: %v", err)
	}
}

func TestUnlockTimeoutFlagsReachTheAgentAndTheSuccessLine(t *testing.T) {
	t.Parallel()

	tests := []struct {
		args      []string
		idle, max time.Duration
		idleText  string
		maxText   string
	}{
		{args: []string{"--idle", "30m", "--max", "2h"}, idle: 30 * time.Minute, max: 2 * time.Hour, idleText: "30m", maxText: "2h"},
		{args: []string{"--idle", "45s", "--max", "1h30m"}, idle: 45 * time.Second, max: 90 * time.Minute, idleText: "45s", maxText: "1h30m"},
		{args: []string{"--idle", "8h", "--max", "24h"}, idle: 8 * time.Hour, max: 24 * time.Hour, idleText: "8h", maxText: "24h"},
		{args: []string{"--idle", "2h", "--max", "2h"}, idle: 2 * time.Hour, max: 2 * time.Hour, idleText: "2h", maxText: "2h"},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			path := newVault(t)
			h := newVaultHarness(t, masterPassword)

			code := h.run(t, append([]string{"--vault", path, "unlock"}, tt.args...)...)

			assertExit(t, h, code, 0)
			if got, want := h.stdout.String(), unlockedLine(path, tt.idleText, tt.maxText); got != want {
				t.Fatalf("stdout = %q, want %q", got, want)
			}
			assertAgentCalls(t, h.agent, putCall(t, path, tt.idle, tt.max))
		})
	}
}

func TestUnlockAndLockUsageErrorsComeBeforeAnyPromptOrAgentCall(t *testing.T) {
	t.Parallel()

	const (
		idleRange = "--idle must be greater than 0 and at most 8h"
		maxRange  = "--max must be greater than 0 and at most 24h"
		idleOrder = "--idle must not be greater than --max"
	)
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "idle 0", args: []string{"unlock", "--idle", "0"}, want: idleRange},
		{name: "idle negative", args: []string{"unlock", "--idle", "-5m"}, want: idleRange},
		{name: "idle 8h1m", args: []string{"unlock", "--idle", "8h1m", "--max", "24h"}, want: idleRange},
		{name: "max 0", args: []string{"unlock", "--max", "0"}, want: maxRange},
		{name: "max 24h1m", args: []string{"unlock", "--max", "24h1m"}, want: maxRange},
		{name: "idle above max", args: []string{"unlock", "--idle", "3h", "--max", "2h"}, want: idleOrder},
		{name: "idle above default max", args: []string{"unlock", "--idle", "8h", "--max", "7h"}, want: idleOrder},
		{name: "unlock no-agent", args: []string{"unlock", "--no-agent"}, want: "--no-agent cannot be used with unlock"},
		{name: "no-agent unlock", args: []string{"--no-agent", "unlock"}, want: "--no-agent cannot be used with unlock"},
		{name: "unlock password-stdin no-agent", args: []string{"--password-stdin", "unlock", "--no-agent"}, want: "--no-agent cannot be used with unlock"},
		{name: "lock no-agent", args: []string{"lock", "--no-agent"}, want: "--no-agent cannot be used with lock"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := newVault(t)
			h := newVaultHarness(t)
			h.deps.Streams.In = untouchedStdin{t: t}

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			assertExit(t, h, code, 2)
			if got, want := h.stderr.String(), "save_pwd: "+tt.want+"\n"+helpHint+"\n"; got != want {
				t.Fatalf("stderr = %q, want %q", got, want)
			}
			if h.stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", h.stdout.String())
			}
			assertPrompts(t, h)
			assertAgentCalls(t, h.agent)
		})
	}
}

func TestUnlockWithAnUnparsableDurationIsAUsageError(t *testing.T) {
	t.Parallel()

	path := newVault(t)
	h := newVaultHarness(t)

	code := h.run(t, "--vault", path, "unlock", "--idle", "soon")

	assertExit(t, h, code, 2)
	if !strings.Contains(h.stderr.String(), "soon") || !strings.HasSuffix(h.stderr.String(), helpHint+"\n") {
		t.Fatalf("stderr = %q, want cobra's flag error and the help hint", h.stderr.String())
	}
	assertPrompts(t, h)
	assertAgentCalls(t, h.agent)
}

func TestUnlockUpgradesAFormat1VaultAndSaysSo(t *testing.T) {
	t.Parallel()

	path := v1FixtureVault(t)
	if v := formatVersion(t, path); v != 1 {
		t.Fatalf("fixture format = %d, want 1", v)
	}
	h := newVaultHarness(t, masterPassword)

	code := h.run(t, "--vault", path, "unlock")

	assertExit(t, h, code, 0)
	if got, want := h.stderr.String(), upgradeNote(path); got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
	if got, want := h.stdout.String(), unlockedLine(path, "15m", "8h"); got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if v := formatVersion(t, path); v != 2 {
		t.Fatalf("format after unlock = %d, want 2", v)
	}
	if err := opensWithKey(t, path, putKey(t, h.agent, path)); err != nil {
		t.Fatalf("the put key does not open the upgraded vault: %v", err)
	}
	get := getGithubAs(t, path, masterPassword)
	if !strings.Contains(get.stdout.String(), "Password: "+entryPassword+"\n") {
		t.Fatalf("get after the upgrade = %q, want the github entry", get.stdout.String())
	}
}

func TestUnlockFailuresSendNothingToTheAgent(t *testing.T) {
	t.Parallel()

	t.Run("wrong password", func(t *testing.T) {
		path := vaultWithGithub(t)
		h := newVaultHarness(t, "wrong master pw")

		code := h.run(t, "--vault", path, "unlock")

		assertExit(t, h, code, 1)
		if got := h.stderr.String(); got != unlockLine {
			t.Fatalf("stderr = %q, want %q", got, unlockLine)
		}
		if h.stdout.Len() != 0 {
			t.Fatalf("stdout = %q, want empty", h.stdout.String())
		}
		assertAgentCalls(t, h.agent)
	})
	t.Run("missing vault", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing.db")
		h := newVaultHarness(t, masterPassword)

		code := h.run(t, "--vault", path, "unlock")

		assertFailure(t, h, code, `no vault at `+path+`; run "save_pwd init" first`)
		assertAgentCalls(t, h.agent)
		assertNoFile(t, path)
	})
}

func TestUnlockReportsAnAgentPutFailure(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword)
	h.agent.errs[opPut] = errors.New("pipe busy")

	code := h.run(t, "--vault", path, "unlock")

	assertExit(t, h, code, 1)
	if got, want := h.stderr.String(), "save_pwd: could not start or reach the unlock agent: pipe busy\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
	if h.stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want no success line", h.stdout.String())
	}
	assertPromptedSecretsWiped(t, h)
}

func TestUnlockPrintsTheExposureWarningAsGetDoesBeforeTheSuccessLine(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	get := newVaultHarness(t, masterPassword)
	get.reportExposure()
	if code := get.run(t, "--vault", path, "get", "github"); code != 0 {
		t.Fatalf("get exit = %d (stderr %q)", code, get.stderr.String())
	}
	getWarnings, _ := warningLines(get.stderr.String())
	assertExposureWarning(t, getWarnings, path)

	h := newVaultHarness(t, masterPassword)
	h.reportExposure()
	var combined bytes.Buffer
	h.deps.Streams.Out = &combined
	h.deps.Streams.Err = &combined

	code := h.run(t, "--vault", path, "unlock")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (output %q)", code, combined.String())
	}
	if got, want := combined.String(), getWarnings[0]+unlockedLine(path, "15m", "8h"); got != want {
		t.Fatalf("output = %q, want %q", got, want)
	}
}

func TestLockLocksEveryVault(t *testing.T) {
	t.Parallel()

	h := newVaultHarness(t)
	h.agent.hold("some vault", randomKey(t))

	code := h.run(t, "lock")

	assertExit(t, h, code, 0)
	if got, want := h.stdout.String(), "All vaults locked.\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if h.stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", h.stderr.String())
	}
	assertAgentCalls(t, h.agent, agentCall{op: opLock})
	if len(h.agent.keys) != 0 {
		t.Fatalf("the agent still holds %d keys", len(h.agent.keys))
	}
}

func TestLockReportsAnAgentFailure(t *testing.T) {
	t.Parallel()

	h := newVaultHarness(t)
	h.agent.errs[opLock] = errors.New("the unlock agent endpoint belongs to another user")

	code := h.run(t, "lock")

	assertExit(t, h, code, 1)
	if got, want := h.stderr.String(), "save_pwd: could not reach the unlock agent: the unlock agent endpoint belongs to another user\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
	if h.stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", h.stdout.String())
	}
}

func TestHiddenAgentSubcommandRunsServeAgent(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		err    error
		code   int
		stderr string
	}{
		{name: "clean stop", code: 0},
		{name: "failure", err: errors.New("pipe already exists"), code: 1, stderr: "save_pwd: pipe already exists\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newVaultHarness(t)
			calls := 0
			h.deps.ServeAgent = func(ctx context.Context) error {
				calls++
				if ctx == nil {
					t.Error("ServeAgent got a nil context")
				}
				return tt.err
			}

			code := h.run(t, "agent")

			assertExit(t, h, code, tt.code)
			if calls != 1 {
				t.Fatalf("ServeAgent calls = %d, want 1", calls)
			}
			if got := h.stderr.String(); got != tt.stderr {
				t.Fatalf("stderr = %q, want %q", got, tt.stderr)
			}
			if h.stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", h.stdout.String())
			}
			assertAgentCalls(t, h.agent)
		})
	}
}

func TestRootHelpListsUnlockLockAndNoAgentButNotTheAgentSubcommand(t *testing.T) {
	t.Parallel()

	h := newVaultHarness(t)

	code := h.run(t, "--help")

	assertExit(t, h, code, 0)
	help := h.stdout.String()
	for _, want := range []string{
		"\n  unlock      ",
		"\n  lock        ",
		"--no-agent",
		"never use the unlock agent; always ask for the master password",
	} {
		if !strings.Contains(help, want) {
			t.Fatalf("help =\n%s\nwant it to contain %q", help, want)
		}
	}
	if strings.Contains(help, "\n  agent ") {
		t.Fatalf("help =\n%s\nlists the hidden agent subcommand", help)
	}
}
