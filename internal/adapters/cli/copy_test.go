package cli_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"save_pwd/internal/adapters/cli"
	"save_pwd/internal/adapters/encfile"
	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

const (
	clearedLine = "Clipboard cleared.\n"
	changedLine = "The clipboard changed since the copy, so it was not cleared.\n"
)

func copiedNotice(d string) string {
	return "Password copied to the clipboard; it will be cleared in " + d + " (Ctrl+C clears it now)\n"
}

// clipboardCall is one call the CLI made on the fake clipboard, with the
// state of the context it passed.
type clipboardCall struct {
	op          string // "Set" or "Get"
	text        string // what Set was given
	ctxDone     bool
	hasDeadline bool
}

func (c clipboardCall) String() string {
	if c.op == "Get" {
		return "Get"
	}
	return "Set(" + c.text + ")"
}

// fakeClipboard is an in-memory cli.Clipboard. setErrs[i] and getErrs[i],
// when non-nil, fail the i-th Set or Get call without changing text.
type fakeClipboard struct {
	text    string
	calls   []clipboardCall
	setErrs []error
	getErrs []error
	sets    int
	gets    int
}

func (c *fakeClipboard) Set(ctx context.Context, text string) error {
	c.record(ctx, "Set", text)
	i := c.sets
	c.sets++
	if i < len(c.setErrs) && c.setErrs[i] != nil {
		return c.setErrs[i]
	}
	c.text = text
	return nil
}

func (c *fakeClipboard) Get(ctx context.Context) (string, error) {
	c.record(ctx, "Get", "")
	i := c.gets
	c.gets++
	if i < len(c.getErrs) && c.getErrs[i] != nil {
		return "", c.getErrs[i]
	}
	return c.text, nil
}

func (c *fakeClipboard) record(ctx context.Context, op, text string) {
	_, deadline := ctx.Deadline()
	c.calls = append(c.calls, clipboardCall{op: op, text: text, ctxDone: ctx.Err() != nil, hasDeadline: deadline})
}

func (c *fakeClipboard) ops() []string {
	ops := make([]string, len(c.calls))
	for i, call := range c.calls {
		ops[i] = call.String()
	}
	return ops
}

// fakeAfter stands in for time.After. It records the durations it is asked
// for and runs hook first, which can change the clipboard or cancel the
// test's context, as the user or a signal would during the countdown. The
// channel it returns has already fired, unless never is set.
type fakeAfter struct {
	durations []time.Duration
	hook      func()
	never     bool
}

func (a *fakeAfter) after(d time.Duration) <-chan time.Time {
	a.durations = append(a.durations, d)
	if a.hook != nil {
		a.hook()
	}
	ch := make(chan time.Time, 1)
	if !a.never {
		ch <- time.Date(2026, 11, 20, 10, 0, 30, 0, time.UTC)
	}
	return ch
}

// copyHarness is a vault harness with a fake clipboard and a fake After.
type copyHarness struct {
	vaultHarness
	clip  *fakeClipboard
	after *fakeAfter
}

func newCopyHarness(t *testing.T, secrets ...string) *copyHarness {
	t.Helper()
	h := &copyHarness{vaultHarness: newVaultHarness(t, secrets...), clip: &fakeClipboard{}, after: &fakeAfter{}}
	h.deps.Clipboard = h.clip
	h.deps.After = h.after.after
	return h
}

func (h *copyHarness) runCtx(ctx context.Context, args ...string) int {
	return cli.Execute(ctx, args, h.deps)
}

func (h *copyHarness) assertClipboardUntouched(t *testing.T) {
	t.Helper()
	if len(h.clip.calls) != 0 {
		t.Fatalf("clipboard calls = %q, want none", h.clip.ops())
	}
	if len(h.after.durations) != 0 {
		t.Fatalf("After was called with %v, want no countdown", h.after.durations)
	}
}

func (h *copyHarness) assertOps(t *testing.T, want ...string) {
	t.Helper()
	if got := h.clip.ops(); !slices.Equal(got, want) {
		t.Fatalf("clipboard calls = %q, want %q", got, want)
	}
}

func (h *copyHarness) assertNoPasswordPrinted(t *testing.T) {
	t.Helper()
	for stream, s := range map[string]string{"stdout": h.stdout.String(), "stderr": h.stderr.String()} {
		if strings.Contains(s, entryPassword) {
			t.Fatalf("%s contains the password: %q", stream, s)
		}
	}
}

// assertClearCalls checks that the read-back and the clear ran on a live
// context with a deadline: the clear must survive a cancelled ctx and must
// not hang.
func (h *copyHarness) assertClearCalls(t *testing.T) {
	t.Helper()
	for _, c := range h.clip.calls[1:] {
		if c.ctxDone || !c.hasDeadline {
			t.Fatalf("clear call %s: ctx done = %v, deadline = %v; want a live ctx with a deadline", c, c.ctxDone, c.hasDeadline)
		}
	}
}

// loadHookStore is the real encfile store with hook run on the vault after
// every successful Load.
type loadHookStore struct {
	store app.VaultStore
	hook  func(v *domain.Vault)
}

func (s *loadHookStore) Create(ctx context.Context, mp app.MasterPassword, v domain.Vault) error {
	return s.store.Create(ctx, mp, v)
}

func (s *loadHookStore) Load(ctx context.Context, mp app.MasterPassword) (domain.Vault, error) {
	v, err := s.store.Load(ctx, mp)
	if err == nil {
		s.hook(&v)
	}
	return v, err
}

func (s *loadHookStore) Save(ctx context.Context, mp app.MasterPassword, v domain.Vault) error {
	return s.store.Save(ctx, mp, v)
}

func (h *copyHarness) hookLoad(hook func(v *domain.Vault)) {
	h.deps.NewStore = func(path string) app.VaultStore {
		return &loadHookStore{store: encfile.New(path, cheapParams), hook: hook}
	}
}

func TestCopyClearsAnUnchangedClipboardWhenTheTimeIsUp(t *testing.T) {
	path := vaultWithGithub(t)
	h := newCopyHarness(t, masterPassword)

	code := h.run(t, "--vault", path, "get", "github", "--copy")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	assertGolden(t, "get_masked.golden", h.stdout.String())
	if got, want := h.stderr.String(), copiedNotice("30s")+clearedLine; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
	if got, want := h.after.durations, []time.Duration{30 * time.Second}; !slices.Equal(got, want) {
		t.Fatalf("After durations = %v, want %v", got, want)
	}
	h.assertOps(t, "Set("+entryPassword+")", "Get", "Set()")
	if h.clip.text != "" {
		t.Fatalf("clipboard text = %q, want empty", h.clip.text)
	}
	if first := h.clip.calls[0]; first.ctxDone {
		t.Fatal("the copy ran on a done ctx")
	}
	h.assertClearCalls(t)
	h.assertNoPasswordPrinted(t)
}

func TestCopyClearAfterSetsTheCountdownAndATrailingNewlineStillMatches(t *testing.T) {
	path := vaultWithGithub(t)
	h := newCopyHarness(t, masterPassword)
	// pbpaste and wl-paste may hand the text back with a newline added.
	h.after.hook = func() { h.clip.text = entryPassword + "\n" }

	code := h.run(t, "--vault", path, "get", "github", "--copy", "--clear-after", "45s")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	if got, want := h.after.durations, []time.Duration{45 * time.Second}; !slices.Equal(got, want) {
		t.Fatalf("After durations = %v, want %v", got, want)
	}
	if got, want := h.stderr.String(), copiedNotice("45s")+clearedLine; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
	h.assertOps(t, "Set("+entryPassword+")", "Get", "Set()")
}

func TestCopyAcceptsTheLongestCountdown(t *testing.T) {
	path := vaultWithGithub(t)
	h := newCopyHarness(t, masterPassword)

	code := h.run(t, "--vault", path, "get", "github", "--copy", "--clear-after", "10m")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	if got, want := h.after.durations, []time.Duration{10 * time.Minute}; !slices.Equal(got, want) {
		t.Fatalf("After durations = %v, want %v", got, want)
	}
	if got, want := h.stderr.String(), copiedNotice("10m0s")+clearedLine; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}

func TestCopyWipesTheMasterPasswordBeforeTheCountdown(t *testing.T) {
	path := vaultWithGithub(t)
	h := newCopyHarness(t, masterPassword)
	wiped := false
	h.after.hook = func() {
		mp := h.prompter.replies[0]
		wiped = string(mp) == string(make([]byte, len(mp)))
	}

	code := h.run(t, "--vault", path, "get", "github", "--copy")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	if len(h.after.durations) != 1 {
		t.Fatalf("After called %d times, want 1", len(h.after.durations))
	}
	if !wiped {
		t.Fatal("the master password was not wiped when the countdown began")
	}
}

func TestCopyLeavesAChangedClipboardAlone(t *testing.T) {
	path := vaultWithGithub(t)
	h := newCopyHarness(t, masterPassword)
	h.after.hook = func() { h.clip.text = "something else" }

	code := h.run(t, "--vault", path, "get", "github", "--copy")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	h.assertOps(t, "Set("+entryPassword+")", "Get")
	if h.clip.text != "something else" {
		t.Fatalf("clipboard text = %q, want %q", h.clip.text, "something else")
	}
	if got, want := h.stderr.String(), copiedNotice("30s")+changedLine; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
	h.assertNoPasswordPrinted(t)
}

func TestCopyClearsAnywayWhenTheClipboardCannotBeReadBack(t *testing.T) {
	path := vaultWithGithub(t)
	h := newCopyHarness(t, masterPassword)
	h.clip.getErrs = []error{errors.New("clipboard busy")}

	code := h.run(t, "--vault", path, "get", "github", "--copy")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	h.assertOps(t, "Set("+entryPassword+")", "Get", "Set()")
	if h.clip.text != "" {
		t.Fatalf("clipboard text = %q, want empty", h.clip.text)
	}
	want := copiedNotice("30s") +
		"save_pwd: warning: could not read the clipboard back (clipboard busy); clearing it anyway\n" +
		clearedLine
	if got := h.stderr.String(); got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}

func TestATerminationSignalDuringTheCountdownClearsAtOnce(t *testing.T) {
	tests := []struct {
		name  string
		cause error
		want  int
	}{
		{name: "SIGTERM", cause: cli.SignalError{Signal: syscall.SIGTERM}, want: 143},
		{name: "SIGHUP", cause: cli.SignalError{Signal: syscall.SIGHUP}, want: 129},
		{name: "SIGINT", cause: cli.SignalError{Signal: os.Interrupt}, want: 130},
		{name: "plain cancel", cause: nil, want: 130},
	}
	path := vaultWithGithub(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newCopyHarness(t, masterPassword)
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			h.after.never = true
			h.after.hook = func() { cancel(tt.cause) }

			code := h.runCtx(ctx, "--vault", path, "get", "github", "--copy")

			if code != tt.want {
				t.Fatalf("exit = %d, want %d (stderr %q)", code, tt.want, h.stderr.String())
			}
			h.assertOps(t, "Set("+entryPassword+")", "Get", "Set()")
			h.assertClearCalls(t)
			if got, want := h.stderr.String(), copiedNotice("30s")+clearedLine+interruptedLine; got != want {
				t.Fatalf("stderr = %q, want %q", got, want)
			}
			h.assertNoPasswordPrinted(t)
		})
	}
}

func TestCopyNeverTouchesTheClipboardBeforeTheEntryIsInHand(t *testing.T) {
	t.Run("wrong master password", func(t *testing.T) {
		path := vaultWithGithub(t)
		h := newCopyHarness(t, "wrong master pw")

		code := h.run(t, "--vault", path, "get", "github", "--copy")

		if code != 1 {
			t.Fatalf("exit = %d, want 1 (stderr %q)", code, h.stderr.String())
		}
		if got := h.stderr.String(); got != unlockLine {
			t.Fatalf("stderr = %q, want %q", got, unlockLine)
		}
		h.assertClipboardUntouched(t)
	})
	t.Run("missing vault", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "none.db")
		h := newCopyHarness(t, masterPassword)

		code := h.run(t, "--vault", path, "get", "github", "--copy")

		assertFailure(t, h.vaultHarness, code, "no vault at "+path)
		h.assertClipboardUntouched(t)
	})
	t.Run("missing entry", func(t *testing.T) {
		path := vaultWithGithub(t)
		h := newCopyHarness(t, masterPassword)

		code := h.run(t, "--vault", path, "get", "nope", "--copy")

		assertFailure(t, h.vaultHarness, code, `entry "nope" not found`)
		h.assertClipboardUntouched(t)
	})
	t.Run("ctx cancelled before the command", func(t *testing.T) {
		path := vaultWithGithub(t)
		h := newCopyHarness(t, masterPassword)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		code := h.runCtx(ctx, "--vault", path, "get", "github", "--copy")

		assertInterrupted(t, h.vaultHarness, code)
		h.assertClipboardUntouched(t)
	})
	t.Run("ctx cancelled right after the unlock", func(t *testing.T) {
		path := vaultWithGithub(t)
		h := newCopyHarness(t, masterPassword)
		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		h.hookLoad(func(*domain.Vault) { cancel(cli.SignalError{Signal: os.Interrupt}) })

		code := h.runCtx(ctx, "--vault", path, "get", "github", "--copy")

		assertInterrupted(t, h.vaultHarness, code)
		h.assertClipboardUntouched(t)
	})
}

func TestCopyFailureToSetExitsOneWithoutACountdown(t *testing.T) {
	path := vaultWithGithub(t)
	h := newCopyHarness(t, masterPassword)
	h.clip.setErrs = []error{errors.New("clipboard locked")}

	code := h.run(t, "--vault", path, "get", "github", "--copy")

	assertFailure(t, h.vaultHarness, code, "copy to clipboard")
	if got, want := h.stderr.String(), "save_pwd: copy to clipboard: clipboard locked\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
	h.assertOps(t, "Set("+entryPassword+")")
	if len(h.after.durations) != 0 {
		t.Fatalf("After was called with %v, want no countdown", h.after.durations)
	}
}

func TestCopyFailureToClearExitsOne(t *testing.T) {
	const clearFailed = "save_pwd: could not clear clipboard: access denied\n"
	t.Run("after expiry", func(t *testing.T) {
		path := vaultWithGithub(t)
		h := newCopyHarness(t, masterPassword)
		h.clip.setErrs = []error{nil, errors.New("access denied")}

		code := h.run(t, "--vault", path, "get", "github", "--copy")

		if code != 1 {
			t.Fatalf("exit = %d, want 1 (stderr %q)", code, h.stderr.String())
		}
		h.assertOps(t, "Set("+entryPassword+")", "Get", "Set()")
		if got, want := h.stderr.String(), copiedNotice("30s")+clearFailed; got != want {
			t.Fatalf("stderr = %q, want %q", got, want)
		}
		h.assertNoPasswordPrinted(t)
	})
	t.Run("after SIGTERM", func(t *testing.T) {
		path := vaultWithGithub(t)
		h := newCopyHarness(t, masterPassword)
		h.clip.setErrs = []error{nil, errors.New("access denied")}
		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		h.after.never = true
		h.after.hook = func() { cancel(cli.SignalError{Signal: syscall.SIGTERM}) }

		code := h.runCtx(ctx, "--vault", path, "get", "github", "--copy")

		// Not 143: the password is still on the clipboard, which the user
		// must learn even though they asked to stop.
		if code != 1 {
			t.Fatalf("exit = %d, want 1 (stderr %q)", code, h.stderr.String())
		}
		h.assertOps(t, "Set("+entryPassword+")", "Get", "Set()")
		if got, want := h.stderr.String(), copiedNotice("30s")+clearFailed; got != want {
			t.Fatalf("stderr = %q, want %q", got, want)
		}
		h.assertNoPasswordPrinted(t)
	})
}

// brokenWriter fails every Write, like stdout on a closed pipe.
type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestCopyClearsBeforeFailingWhenStdoutCannotBeWritten(t *testing.T) {
	path := vaultWithGithub(t)
	h := newCopyHarness(t, masterPassword)
	h.deps.Streams.Out = brokenWriter{}

	code := h.run(t, "--vault", path, "get", "github", "--copy")

	if code != 1 {
		t.Fatalf("exit = %d, want 1 (stderr %q)", code, h.stderr.String())
	}
	h.assertOps(t, "Set("+entryPassword+")", "Get", "Set()")
	if h.clip.text != "" {
		t.Fatalf("clipboard text = %q, want empty", h.clip.text)
	}
	if len(h.after.durations) != 0 {
		t.Fatalf("After was called with %v, want no countdown after a failed write", h.after.durations)
	}
	if got, want := h.stderr.String(), clearedLine+"save_pwd: write entry: broken pipe\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
	h.assertNoPasswordPrinted(t)
}

func TestCopyRefusesAPasswordThePlatformWouldMangle(t *testing.T) {
	const refusal = "save_pwd: this password cannot be copied safely (it contains a NUL byte or invalid UTF-8); use --field password\n"
	t.Run("NUL byte", func(t *testing.T) {
		path := newVault(t)
		add := newVaultHarness(t).withStdin(masterPassword + "\n" + "pw\x00with-nul\n")
		if code := add.run(t, "--password-stdin", "--vault", path, "add", "nul"); code != 0 {
			t.Fatalf("add exit = %d (stderr %q)", code, add.stderr.String())
		}
		h := newCopyHarness(t, masterPassword)

		code := h.run(t, "--vault", path, "get", "nul", "--copy")

		assertFailure(t, h.vaultHarness, code, "cannot be copied safely")
		if got := h.stderr.String(); got != refusal {
			t.Fatalf("stderr = %q, want %q", got, refusal)
		}
		h.assertClipboardUntouched(t)
	})
	t.Run("invalid UTF-8", func(t *testing.T) {
		// The vault's JSON payload turns invalid UTF-8 from a stdin line into
		// U+FFFD on save, so the entry is served by the store as another
		// writer of the format could have stored it.
		path := vaultWithGithub(t)
		h := newCopyHarness(t, masterPassword)
		h.hookLoad(func(v *domain.Vault) { replaceGithubPassword(t, v, "pw\xff\xfe") })

		code := h.run(t, "--vault", path, "get", "github", "--copy")

		assertFailure(t, h.vaultHarness, code, "cannot be copied safely")
		if got := h.stderr.String(); got != refusal {
			t.Fatalf("stderr = %q, want %q", got, refusal)
		}
		h.assertClipboardUntouched(t)
	})
}

func replaceGithubPassword(t *testing.T, v *domain.Vault, password string) {
	t.Helper()
	name, err := domain.NewName("github")
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	e, err := v.Get(name)
	if err != nil {
		t.Fatalf("Get github: %v", err)
	}
	pw, err := domain.NewPassword(password)
	if err != nil {
		t.Fatalf("NewPassword: %v", err)
	}
	f := e.Fields()
	f.Password = pw
	changed, err := domain.NewEntry(f)
	if err != nil {
		t.Fatalf("NewEntry: %v", err)
	}
	if err := v.Replace(changed); err != nil {
		t.Fatalf("Replace: %v", err)
	}
}

func TestCopyUsageErrorsBeforeAnyAccess(t *testing.T) {
	const outOfRange = "save_pwd: --clear-after must be greater than 0 and at most 10m\n"
	tests := []struct {
		name   string
		args   []string
		stderr string // the whole stderr; empty means only the exit code and the hint are checked
	}{
		{name: "field", args: []string{"--copy", "--field", "password"}, stderr: "save_pwd: --field and --copy are mutually exclusive\n"},
		{name: "json", args: []string{"--copy", "--json"}, stderr: "save_pwd: --json and --copy are mutually exclusive\n"},
		{name: "show", args: []string{"--copy", "--show"}, stderr: "save_pwd: --show and --copy are mutually exclusive\n"},
		{name: "clear-after without copy", args: []string{"--clear-after", "45s"}, stderr: "save_pwd: --clear-after requires --copy\n"},
		{name: "zero", args: []string{"--copy", "--clear-after", "0s"}, stderr: outOfRange},
		{name: "negative", args: []string{"--copy", "--clear-after", "-1s"}, stderr: outOfRange},
		{name: "too long", args: []string{"--copy", "--clear-after", "11m"}, stderr: outOfRange},
		{name: "unparsable", args: []string{"--copy", "--clear-after", "abc"}},
	}
	for _, tt := range tests {
		for _, stdin := range []bool{false, true} {
			t.Run(tt.name+map[bool]string{false: "/prompted", true: "/stdin"}[stdin], func(t *testing.T) {
				h := newCopyHarness(t)
				store := h.countStoreCalls()
				args := []string{"--vault", filepath.Join(h.dir, "v.db")}
				if stdin {
					h.deps.Streams.In = unreadableStdin{t: t}
					args = append(args, "--password-stdin")
				}

				code := h.run(t, append(append(args, "get", "github"), tt.args...)...)

				if code != 2 {
					t.Fatalf("exit = %d, want 2 (stderr %q)", code, h.stderr.String())
				}
				stderr := h.stderr.String()
				if tt.stderr != "" && stderr != tt.stderr+helpHint+"\n" {
					t.Fatalf("stderr = %q, want %q", stderr, tt.stderr+helpHint+"\n")
				}
				if !strings.Contains(stderr, helpHint) {
					t.Fatalf("stderr = %q, want the usage hint", stderr)
				}
				assertPrompts(t, h.vaultHarness)
				assertStoreCalls(t, store, 0, 0)
				h.assertClipboardUntouched(t)
			})
		}
	}
}

func TestCopyOnAnExposedVaultWarnsOnceAndStillClears(t *testing.T) {
	path := vaultWithGithub(t)
	h := newCopyHarness(t, masterPassword)
	h.reportExposure()

	code := h.run(t, "--vault", path, "get", "github", "--copy")

	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, h.stderr.String())
	}
	assertGolden(t, "get_masked.golden", h.stdout.String())
	warnings, rest := warningLines(h.stderr.String())
	assertExposureWarning(t, warnings, path)
	if want := copiedNotice("30s") + clearedLine; rest != want {
		t.Fatalf("stderr besides the warning = %q, want %q", rest, want)
	}
	h.assertOps(t, "Set("+entryPassword+")", "Get", "Set()")
}
