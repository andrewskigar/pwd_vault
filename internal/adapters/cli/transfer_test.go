package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCSV(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "in.csv")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const chromeCSV = "name,url,username,password,note\n" +
	"gitlab,https://gitlab.com,bob,pw-gitlab,\n" +
	"github,https://github.com,carol,pw-carol,second account\n"

func TestImportAddsRenamesAndIsIdempotent(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	in := writeCSV(t, chromeCSV)

	h := newVaultHarness(t, masterPassword)
	if code := h.run(t, "--vault", path, "import", in); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
	}
	want := "Imported 2 entries into " + path + ".\n  \"github\" added as \"github (2)\"\n"
	if got := h.stdout.String(); got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if !strings.Contains(h.stderr.String(), "warning: "+in+" holds your passwords in plain text") {
		t.Fatalf("stderr = %q, want the plaintext warning", h.stderr.String())
	}
	v := loadEntries(t, path)
	for _, n := range []string{"github", "github (2)", "gitlab"} {
		if !hasEntry(t, v, n) {
			t.Fatalf("%s missing", n)
		}
	}
	assertPromptedSecretsWiped(t, h)

	again := newVaultHarness(t, masterPassword)
	if code := again.run(t, "--vault", path, "import", in); code != 0 {
		t.Fatalf("second import exit = %d (stderr %q)", code, again.stderr.String())
	}
	// gitlab is stored as imported, and carol's github row as "github (2)":
	// importing the same file again adds nothing.
	if got, want := again.stdout.String(), "Imported 0 entries into "+path+" (2 already present).\n"; got != want {
		t.Fatalf("second import stdout = %q, want %q", got, want)
	}
}

func TestImportDryRunSavesNothing(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	before := readFile(t, path)
	h := newVaultHarness(t, masterPassword)

	if code := h.run(t, "--vault", path, "import", writeCSV(t, chromeCSV), "--dry-run"); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
	}
	if out := h.stdout.String(); !strings.HasPrefix(out, "Would import 2 entries") || !strings.HasSuffix(out, "Nothing was saved.\n") {
		t.Fatalf("stdout = %q", out)
	}
	assertUnchanged(t, path, before)
}

func TestImportRefusesBadInputBeforeSavingAnything(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		csv      string
		args     []string
		code     int
		stderr   string
		unlocked bool
	}{
		{name: "invalid date, before any prompt", csv: "name,password,expires_on\na,p,31/01/2030\n",
			code: 2, stderr: "save_pwd: row 2: date must be a real day written YYYY-MM-DD"},
		{name: "no password column", csv: "name,url\na,b\n",
			code: 2, stderr: "the file has no password column"},
		{name: "a field too long, found after unlock", csv: "name,password,username\na,p," + strings.Repeat("u", 300) + "\n",
			code: 2, stderr: "save_pwd: row 2: username must be at most 256 bytes", unlocked: true},
		{name: "a clash under fail", csv: chromeCSV, args: []string{"--on-duplicate", "fail"},
			code: 1, stderr: "save_pwd: row 3: entry \"github\" already exists", unlocked: true},
		{name: "unknown policy", csv: chromeCSV, args: []string{"--on-duplicate", "merge"},
			code: 2, stderr: "save_pwd: --on-duplicate must be rename, skip or fail"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			before := readFile(t, path)
			var secrets []string
			if tt.unlocked {
				secrets = []string{masterPassword}
			}
			h := newVaultHarness(t, secrets...)

			args := append([]string{"--vault", path, "import", writeCSV(t, tt.csv)}, tt.args...)
			code := h.run(t, args...)

			if code != tt.code {
				t.Fatalf("exit = %d, want %d (stderr %q)", code, tt.code, h.stderr.String())
			}
			if !strings.Contains(h.stderr.String(), tt.stderr) {
				t.Fatalf("stderr = %q, want %q", h.stderr.String(), tt.stderr)
			}
			assertUnchanged(t, path, before)
		})
	}
}

func TestExportWritesAnOwnerOnlyCSVThatImportsBack(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	out := filepath.Join(t.TempDir(), "export.csv")
	h := newVaultHarness(t, masterPassword)

	if code := h.run(t, "--vault", path, "export", out); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
	}
	if got, want := h.stdout.String(), "Exported 1 entry to "+out+"\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if want := "name,kind,username,password,url,notes,expires_on\ngithub,site,alice," + entryPassword + ",https://github.com,2FA on,2027-01-31\n"; string(data) != want {
		t.Fatalf("export = %q, want %q", data, want)
	}
	assertPromptedSecretsWiped(t, h)

	// The export imports into a new vault as the same entry.
	fresh := newVault(t)
	imp := newVaultHarness(t, masterPassword)
	if code := imp.run(t, "--vault", fresh, "import", out); code != 0 {
		t.Fatalf("import exit = %d (stderr %q)", code, imp.stderr.String())
	}
	show := newVaultHarness(t, masterPassword)
	if code := show.run(t, "--vault", fresh, "get", "github", "--field", "password"); code != 0 || show.stdout.String() != entryPassword+"\n" {
		t.Fatalf("round-tripped password = %q (exit %d)", show.stdout.String(), code)
	}
}

func TestExportNeverOverwritesAndNeverUsesTheAgentKey(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	existing := writeCSV(t, "keep me")

	// Unlocked, but export still asks for the master password.
	h := unlockedHarness(t, path, masterPassword)
	code := h.run(t, "--vault", path, "export", existing)

	if code != 1 {
		t.Fatalf("exit = %d, want 1 (stderr %q)", code, h.stderr.String())
	}
	if got := h.prompter.prompts; len(got) != 1 || got[0] != "Master password: " {
		t.Fatalf("prompts = %q, want the master password", got)
	}
	if got := h.stderr.String(); got != "save_pwd: "+existing+" already exists; export never overwrites a file\n" {
		t.Fatalf("stderr = %q", got)
	}
	if data, _ := os.ReadFile(existing); string(data) != "keep me" {
		t.Fatalf("existing file changed to %q", data)
	}
}
