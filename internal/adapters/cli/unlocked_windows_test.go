package cli_test

import (
	"strings"
	"testing"
)

// Windows paths are case-insensitive, and filepath.EvalSymlinks returns each
// component as it is spelled on disk, so the agent indexes every spelling of
// one vault under one path: unlocking with one spelling serves the others.
func TestAgentIndexIgnoresTheCaseOfAWindowsPath(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	spellings := []string{strings.ToUpper(path), strings.ToLower(path)}

	for _, spelling := range spellings {
		h := newVaultHarness(t, masterPassword)
		if code := h.run(t, "--vault", spelling, "unlock"); code != 0 {
			t.Fatalf("unlock %s: exit = %d (stderr %q)", spelling, code, h.stderr.String())
		}
		if len(h.agent.calls) == 0 || h.agent.calls[0].op != opPut || h.agent.calls[0].path != agentIndex(t, path) {
			t.Fatalf("unlock %s: agent calls = %+v, want a Put under %s", spelling, h.agent.calls, agentIndex(t, path))
		}
	}

	for _, spelling := range spellings {
		// No master password is scripted: a prompt would fail the command.
		h := unlockedHarness(t, path)
		if code := h.run(t, "--vault", spelling, "get", "github", "--field", "username"); code != 0 {
			t.Fatalf("get via %s: exit = %d (stderr %q)", spelling, code, h.stderr.String())
		}
		if got := h.stdout.String(); got != "alice\n" {
			t.Fatalf("get via %s: stdout = %q, want alice", spelling, got)
		}
		assertPrompts(t, h)
	}
}
