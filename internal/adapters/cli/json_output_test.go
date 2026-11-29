package cli_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// getJSONKeys and listJSONKeys are the agreed key orders (user stories 19, 21).
var (
	getJSONKeys  = []string{"name", "kind", "username", "password", "url", "notes", "created", "updated", "expires"}
	listJSONKeys = []string{"name", "kind", "username", "url", "created", "updated", "expires"}
)

// jsonKeys returns the keys of one JSON object in document order and fails
// unless every value is a string.
func jsonKeys(t *testing.T, dec *json.Decoder) []string {
	t.Helper()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("token = %v (err %v), want {", tok, err)
	}
	var keys []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("key: %v", err)
		}
		keys = append(keys, tok.(string))
		v, err := dec.Token()
		if err != nil {
			t.Fatalf("value of %v: %v", tok, err)
		}
		if _, ok := v.(string); !ok {
			t.Fatalf("value of %v = %#v, want a string", tok, v)
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		t.Fatalf("token = %v (err %v), want }", tok, err)
	}
	return keys
}

func assertKeys(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("keys = %q, want %q", got, want)
	}
}

func assertOneLine(t *testing.T, out string) {
	t.Helper()
	if !strings.HasSuffix(out, "\n") || strings.Count(out, "\n") != 1 {
		t.Fatalf("stdout = %q, want exactly one line", out)
	}
}

func TestGetJSONPrintsOneMaskedObject(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		args   []string
		golden string
	}{
		{name: "masked", args: []string{"get", "github", "--json"}, golden: "get_json.golden"},
		{name: "shown", args: []string{"get", "GITHUB", "--json", "--show"}, golden: "get_json_shown.golden"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			h := newVaultHarness(t, masterPassword)

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			if code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
			}
			assertGolden(t, tt.golden, h.stdout.String())
			if h.stderr.Len() != 0 {
				t.Fatalf("stderr = %q, want empty", h.stderr.String())
			}
		})
	}
}

func TestGetJSONExactBytesAndMasking(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword)

	code := h.run(t, "--vault", path, "get", "github", "--json")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	// Independent of the golden file: the spec's user story 19 line verbatim.
	want := `{"name":"github","kind":"site","username":"alice","password":"********","url":"https://github.com",` +
		`"notes":"2FA on","created":"2026-11-20T10:00:00Z","updated":"2026-11-20T10:00:00Z","expires":"2027-01-31"}` + "\n"
	if got := h.stdout.String(); got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if strings.Contains(h.stdout.String(), entryPassword) {
		t.Fatal("get --json without --show printed the password")
	}
}

func TestGetJSONDecodesToExactlyNineStringKeys(t *testing.T) {
	t.Parallel()

	for _, show := range []bool{false, true} {
		name := "masked"
		args := []string{"get", "github", "--json"}
		if show {
			name = "shown"
			args = append(args, "--show")
		}
		t.Run(name, func(t *testing.T) {
			path := vaultWithGithub(t)
			h := newVaultHarness(t, masterPassword)

			code := h.run(t, append([]string{"--vault", path}, args...)...)

			if code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
			}
			var m map[string]any
			if err := json.Unmarshal(h.stdout.Bytes(), &m); err != nil {
				t.Fatalf("decode %q: %v", h.stdout.String(), err)
			}
			if len(m) != len(getJSONKeys) {
				t.Fatalf("decoded %d keys %v, want %d", len(m), m, len(getJSONKeys))
			}
			for _, k := range getJSONKeys {
				if _, ok := m[k].(string); !ok {
					t.Fatalf("key %q = %#v, want a string", k, m[k])
				}
			}
			assertKeys(t, jsonKeys(t, json.NewDecoder(bytes.NewReader(h.stdout.Bytes()))), getJSONKeys)
			wantPassword := "********"
			if show {
				wantPassword = entryPassword
			}
			if m["password"] != wantPassword {
				t.Fatalf("password = %q, want %q", m["password"], wantPassword)
			}
		})
	}
}

func TestGetJSONEdgeValues(t *testing.T) {
	t.Parallel()

	path := newVault(t)
	add := newVaultHarness(t, masterPassword, entryPassword, entryPassword)
	if code := add.run(t, "--vault", path, "add", "a<&>b", "--notes", "line1\nline2"); code != 0 {
		t.Fatalf("add exit = %d (stderr %q)", code, add.stderr.String())
	}
	h := newVaultHarness(t, masterPassword)

	code := h.run(t, "--vault", path, "get", "a<&>b", "--json")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	out := h.stdout.String()
	assertOneLine(t, out)
	for _, want := range []string{`"name":"a<&>b"`, `"expires":""`, `"notes":"line1\nline2"`, `"url":""`} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout = %q, want it to contain %s", out, want)
		}
	}
}

func TestGetFieldWithJSONIsAUsageErrorBeforeAnyAccess(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	before := readFile(t, path)
	h := newVaultHarness(t) // any prompt fails the test
	h.deps.Streams.In = unreadableStdin{t: t}
	calls := h.countStoreCalls()

	code := h.run(t, "--vault", path, "get", "github", "--field", "name", "--json")

	if code != 2 {
		t.Fatalf("exit = %d, want 2 (stderr %q)", code, h.stderr.String())
	}
	want := "save_pwd: --field and --json are mutually exclusive\n" + helpHint + "\n"
	if got := h.stderr.String(); got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
	if h.stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", h.stdout.String())
	}
	assertPrompts(t, h)
	assertStoreCalls(t, calls, 0, 0)
	assertUnchanged(t, path, before)
}

func TestListJSONPrintsSortedSummaries(t *testing.T) {
	t.Parallel()

	path := vaultForListing(t)
	h := newVaultHarness(t, masterPassword)

	code := h.run(t, "--vault", path, "list", "--json")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	out := h.stdout.String()
	assertGolden(t, "list_json.golden", out)
	assertOneLine(t, out)
	if h.stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", h.stderr.String())
	}
	dec := json.NewDecoder(strings.NewReader(out))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		t.Fatalf("token = %v (err %v), want [", tok, err)
	}
	var names []string
	for dec.More() {
		raw := json.RawMessage{}
		if err := dec.Decode(&raw); err != nil {
			t.Fatalf("element: %v", err)
		}
		assertKeys(t, jsonKeys(t, json.NewDecoder(bytes.NewReader(raw))), listJSONKeys)
		var e map[string]string
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Fatalf("element %s: %v", raw, err)
		}
		names = append(names, e["name"])
	}
	if got, want := strings.Join(names, ","), "Alpha,beta,zeta"; got != want {
		t.Fatalf("names = %s, want %s", got, want)
	}
}

func TestListJSONHonoursKind(t *testing.T) {
	t.Parallel()

	path := vaultForListing(t)
	h := newVaultHarness(t, masterPassword)

	code := h.run(t, "--vault", path, "list", "--json", "--kind", "card")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	var entries []map[string]string
	if err := json.Unmarshal(h.stdout.Bytes(), &entries); err != nil {
		t.Fatalf("decode %q: %v", h.stdout.String(), err)
	}
	if len(entries) != 1 || entries[0]["name"] != "beta" || entries[0]["kind"] != "card" {
		t.Fatalf("entries = %v, want only the card beta", entries)
	}
}

func TestListJSONWithNothingToShowPrintsAnEmptyArray(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		vault func(t *testing.T) string
		args  []string
	}{
		{name: "empty vault", vault: newVault, args: []string{"list", "--json"}},
		{name: "filter without matches", vault: vaultForListing, args: []string{"list", "--json", "--kind", "other"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := tt.vault(t)
			h := newVaultHarness(t, masterPassword)

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			if code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
			}
			if got := h.stdout.String(); got != "[]\n" {
				t.Fatalf("stdout = %q, want %q", got, "[]\n")
			}
			if h.stderr.Len() != 0 {
				t.Fatalf("stderr = %q, want empty", h.stderr.String())
			}
		})
	}
}

func TestListJSONNeverCarriesPasswordsOrNotes(t *testing.T) {
	t.Parallel()

	secrets := []struct{ name, password, notes string }{
		{name: "one", password: "pw-one-Lk3%", notes: "notes-marker-one"},
		{name: "two", password: "pw-two-Vb8&", notes: "notes-marker-two"},
		{name: "three", password: "pw-three-Zq1*", notes: "notes-marker-three"},
	}
	path := newVault(t)
	for _, s := range secrets {
		add := newVaultHarness(t).withStdin(masterPassword + "\n" + s.password + "\n")
		if code := add.run(t, "--password-stdin", "--vault", path, "add", s.name, "--notes", s.notes); code != 0 {
			t.Fatalf("add %s exit = %d (stderr %q)", s.name, code, add.stderr.String())
		}
	}
	h := newVaultHarness(t, masterPassword)

	code := h.run(t, "--vault", path, "list", "--json")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	var entries []map[string]any
	if err := json.Unmarshal(h.stdout.Bytes(), &entries); err != nil {
		t.Fatalf("decode %q: %v", h.stdout.String(), err)
	}
	if len(entries) != len(secrets) {
		t.Fatalf("entries = %d, want %d", len(entries), len(secrets))
	}
	for _, e := range entries {
		for _, k := range []string{"password", "notes"} {
			if _, ok := e[k]; ok {
				t.Errorf("element %v has a %q key", e, k)
			}
		}
	}
	for _, s := range secrets {
		for stream, out := range map[string]string{"stdout": h.stdout.String(), "stderr": h.stderr.String()} {
			if strings.Contains(out, s.password) {
				t.Errorf("%s contains the password of %s", stream, s.name)
			}
			if strings.Contains(out, s.notes) {
				t.Errorf("%s contains the notes of %s", stream, s.name)
			}
		}
	}
}

func TestJSONWithWrongMasterGivesOnlyTheUnlockError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
	}{
		{name: "get", args: []string{"get", "github", "--json"}},
		{name: "list", args: []string{"list", "--json"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			h := newVaultHarness(t, "wrong master pw")

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			if code != 1 {
				t.Fatalf("exit = %d, want 1 (stderr %q)", code, h.stderr.String())
			}
			if h.stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", h.stdout.String())
			}
			if got := h.stderr.String(); got != unlockLine {
				t.Fatalf("stderr = %q, want %q", got, unlockLine)
			}
		})
	}
}

func TestGetJSONMissingEntryLeavesStdoutEmpty(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword)

	code := h.run(t, "--vault", path, "get", "nope", "--json")

	assertFailure(t, h, code, `entry "nope" not found`)
}

func TestJSONOnAnExposedVaultWarnsOnStderrAndStdoutParses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
	}{
		{name: "get", args: []string{"get", "github", "--json"}},
		{name: "list", args: []string{"list", "--json"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := vaultWithGithub(t)
			h := newVaultHarness(t, masterPassword)
			h.reportExposure()

			code := h.run(t, append([]string{"--vault", path}, tt.args...)...)

			if code != 0 {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
			}
			if !json.Valid(h.stdout.Bytes()) {
				t.Fatalf("stdout = %q, want valid JSON", h.stdout.String())
			}
			warnings, rest := warningLines(h.stderr.String())
			assertExposureWarning(t, warnings, path)
			if rest != "" {
				t.Fatalf("stderr besides the warning = %q, want nothing", rest)
			}
		})
	}
}

func TestGetJSONWipesTheMasterPasswordBeforePrinting(t *testing.T) {
	t.Parallel()

	path := vaultWithGithub(t)
	h := newVaultHarness(t, masterPassword)
	out := &wipeCheckingWriter{h: &h}
	h.deps.Streams.Out = out

	code := h.run(t, "--vault", path, "get", "github", "--json")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	if out.writes == 0 || !out.wipedAtFirst {
		t.Fatalf("writes = %d, wiped before the first = %v; want a write after the wipe", out.writes, out.wipedAtFirst)
	}
}
