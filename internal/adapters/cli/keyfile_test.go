package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// keyFileVault creates a vault that needs a key file, letting init create
// the file; it returns both paths.
func keyFileVault(t *testing.T) (vault, keyFile string) {
	t.Helper()
	dir := t.TempDir()
	vault, keyFile = filepath.Join(dir, "v.db"), filepath.Join(dir, "vault.key")
	h := newVaultHarness(t, masterPassword, masterPassword)
	if code := h.run(t, "--vault", vault, "--key-file", keyFile, "init"); code != 0 {
		t.Fatalf("init exit = %d (stderr %q)", code, h.stderr.String())
	}
	return vault, keyFile
}

func TestInitCreatesAKeyFileTheVaultThenNeeds(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	vault, keyFile := filepath.Join(dir, "v.db"), filepath.Join(dir, "vault.key")
	h := newVaultHarness(t, masterPassword, masterPassword)

	if code := h.run(t, "--vault", vault, "--key-file", keyFile, "init"); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
	}

	data, err := os.ReadFile(keyFile)
	if err != nil || len(data) != 32 {
		t.Fatalf("key file: %d bytes, %v; want 32 random bytes", len(data), err)
	}
	if want := "save_pwd: note: created key file " + keyFile + "; the vault cannot be opened without it"; !strings.Contains(h.stderr.String(), want) {
		t.Fatalf("stderr = %q, want the created-key-file note", h.stderr.String())
	}

	without := newVaultHarness(t, masterPassword)
	if code := without.run(t, "--vault", vault, "list"); code != 1 {
		t.Fatalf("list without the key file: exit = %d, want 1", code)
	}
	if got, want := without.stderr.String(), "save_pwd: this vault needs its key file; pass --key-file PATH\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}

	with := newVaultHarness(t, masterPassword)
	if code := with.run(t, "--vault", vault, "--key-file", keyFile, "list"); code != 0 {
		t.Fatalf("list with the key file: exit = %d (stderr %q)", code, with.stderr.String())
	}

	env := newVaultHarness(t, masterPassword)
	env.deps.LookupEnv = mapEnv(map[string]string{"SAVE_PWD_KEY_FILE": keyFile})
	if code := env.run(t, "--vault", vault, "list"); code != 0 {
		t.Fatalf("list with SAVE_PWD_KEY_FILE: exit = %d (stderr %q)", code, env.stderr.String())
	}
}

func TestInitUsesAnExistingFileAsTheKeyFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	vault, keyFile := filepath.Join(dir, "v.db"), filepath.Join(dir, "photo.jpg")
	if err := os.WriteFile(keyFile, []byte("any file can be a key file"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newVaultHarness(t, masterPassword, masterPassword)

	if code := h.run(t, "--vault", vault, "--key-file", keyFile, "init"); code != 0 {
		t.Fatalf("exit = %d (stderr %q)", code, h.stderr.String())
	}
	if strings.Contains(h.stderr.String(), "created key file") {
		t.Fatalf("stderr = %q, want no created note for an existing file", h.stderr.String())
	}
	if data, _ := os.ReadFile(keyFile); string(data) != "any file can be a key file" {
		t.Fatal("init changed the existing key file")
	}
	ok := newVaultHarness(t, masterPassword)
	if code := ok.run(t, "--vault", vault, "--key-file", keyFile, "list"); code != 0 {
		t.Fatalf("list: exit = %d (stderr %q)", code, ok.stderr.String())
	}
}

func TestKeyFileFailures(t *testing.T) {
	t.Parallel()

	vault, keyFile := keyFileVault(t)
	dir := t.TempDir()
	other := filepath.Join(dir, "other.key")
	empty := filepath.Join(dir, "empty.key")
	for _, p := range []string{other, empty} {
		content := "other key"
		if p == empty {
			content = ""
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	plain := vaultWithGithub(t)

	for _, tt := range []struct {
		name, vault, keyFile, stderr string
	}{
		{name: "another key file", vault: vault, keyFile: other, stderr: unlockLine},
		{name: "a missing key file", vault: vault, keyFile: filepath.Join(dir, "absent.key"), stderr: "save_pwd: read key file: open "},
		{name: "an empty key file", vault: vault, keyFile: empty, stderr: "save_pwd: read key file " + empty + ": the key file is empty\n"},
		{name: "a key file for a password vault", vault: plain, keyFile: keyFile, stderr: "save_pwd: this vault does not use a key file; leave out --key-file\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newVaultHarness(t, masterPassword)
			if code := h.run(t, "--vault", tt.vault, "--key-file", tt.keyFile, "list"); code != 1 {
				t.Fatalf("exit = %d, want 1 (stderr %q)", code, h.stderr.String())
			}
			if !strings.HasPrefix(h.stderr.String(), tt.stderr) {
				t.Fatalf("stderr = %q, want it to start with %q", h.stderr.String(), tt.stderr)
			}
		})
	}
}

func TestPasswdKeepsSwitchesOrDropsTheKeyFile(t *testing.T) {
	t.Parallel()

	vault, keyFile := keyFileVault(t)
	newKey := filepath.Join(t.TempDir(), "new.key")
	const second, third, fourth = "second master pw", "third master pw", "fourth master pw"
	passwd := func(current, next string, args ...string) {
		t.Helper()
		h := newVaultHarness(t, current, next, next)
		if code := h.run(t, append([]string{"--vault", vault}, args...)...); code != 0 {
			t.Fatalf("passwd %v: exit = %d (stderr %q)", args, code, h.stderr.String())
		}
	}
	opens := func(pw string, args ...string) bool {
		t.Helper()
		h := newVaultHarness(t, pw)
		return h.run(t, append([]string{"--vault", vault}, append(args, "list")...)...) == 0
	}

	// By default the vault keeps needing the same key file.
	passwd(masterPassword, second, "--key-file", keyFile, "passwd")
	if !opens(second, "--key-file", keyFile) || opens(second) {
		t.Fatal("after passwd, want the same key file still needed")
	}
	// --new-key-file switches to another, created here.
	passwd(second, third, "--key-file", keyFile, "passwd", "--new-key-file", newKey)
	if !opens(third, "--key-file", newKey) || opens(third, "--key-file", keyFile) {
		t.Fatal("after --new-key-file, want only the new key file to open the vault")
	}
	// --no-key-file drops it.
	passwd(third, fourth, "--key-file", newKey, "passwd", "--no-key-file")
	if !opens(fourth) {
		t.Fatal("after --no-key-file, want the password alone to open the vault")
	}

	both := newVaultHarness(t)
	if code := both.run(t, "--vault", vault, "passwd", "--new-key-file", newKey, "--no-key-file"); code != 2 {
		t.Fatalf("both flags: exit = %d, want 2", code)
	}
}
