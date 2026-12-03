package cli_test

import (
	"errors"
	"testing"
	"time"
)

func TestStatusOfALockedVault(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t) // nothing scripted: a prompt would fail

	code := h.run(t, "--vault", path, "status")

	assertExit(t, h, code, 0)
	if got, want := h.stdout.String(), "Vault at "+path+" is locked.\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	assertAgentCalls(t, h.agent, agentCall{op: opStatus, path: agentIndex(t, path)})
	assertPrompts(t, h)
}

func TestStatusOfAnUnlockedVaultTellsWhenItLocks(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	for _, tt := range []struct {
		name       string
		idle, max  time.Duration
		wantSuffix string
	}{
		{name: "idle first", idle: 14*time.Minute + 32400*time.Millisecond, max: 7*time.Hour + 59*time.Minute,
			wantSuffix: "is unlocked; it locks in 14m32s if unused, in 7h59m at the latest.\n"},
		{name: "both at once", idle: 20 * time.Minute, max: 20 * time.Minute,
			wantSuffix: "is unlocked; it locks in 20m.\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := unlockedHarness(t, path)
			h.agent.left[agentIndex(t, path)] = [2]time.Duration{tt.idle, tt.max}

			code := h.run(t, "--vault", path, "status")

			assertExit(t, h, code, 0)
			if got, want := h.stdout.String(), "Vault at "+path+" "+tt.wantSuffix; got != want {
				t.Fatalf("stdout = %q, want %q", got, want)
			}
			// Only a status: no Get, so the idle timer is not restarted.
			assertAgentCalls(t, h.agent, agentCall{op: opStatus, path: agentIndex(t, path)})
		})
	}
}

func TestStatusFailures(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)

	noAgent := newVaultHarness(t)
	if code := noAgent.run(t, "--vault", path, "--no-agent", "status"); code != 2 {
		t.Fatalf("--no-agent: exit = %d, want 2", code)
	}

	broken := newVaultHarness(t)
	broken.agent.errs[opStatus] = errors.New("the unlock agent endpoint belongs to another user")
	if code := broken.run(t, "--vault", path, "status"); code != 1 {
		t.Fatalf("agent failure: exit = %d, want 1", code)
	}
	if got, want := broken.stderr.String(), "save_pwd: could not reach the unlock agent: the unlock agent endpoint belongs to another user\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}

func TestLockVaultLocksOnlyThatVault(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := unlockedHarness(t, path)
	h.agent.hold("other vault", randomKey(t))

	code := h.run(t, "--vault", path, "lock")

	assertExit(t, h, code, 0)
	if got, want := h.stdout.String(), "Locked vault at "+path+".\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	assertAgentCalls(t, h.agent, agentCall{op: opForget, path: agentIndex(t, path)})
	if _, ok := h.agent.keys["other vault"]; !ok || len(h.agent.keys) != 1 {
		t.Fatalf("agent keys = %d, want only the other vault kept", len(h.agent.keys))
	}
}

// SAVE_PWD_VAULT picks the vault other commands use, but only an explicit
// --vault narrows lock: lock alone still locks everything.
func TestLockWithOnlyTheEnvironmentVariableLocksEverything(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := unlockedHarness(t, path)
	h.deps.LookupEnv = mapEnv(map[string]string{"SAVE_PWD_VAULT": path})

	code := h.run(t, "lock")

	assertExit(t, h, code, 0)
	if got := h.stdout.String(); got != "All vaults locked.\n" {
		t.Fatalf("stdout = %q, want all vaults locked", got)
	}
	assertAgentCalls(t, h.agent, agentCall{op: opLock})
}
