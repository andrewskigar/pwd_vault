//go:build unix

package clipboard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	secret = "s3cret"
	// pasted is what every fake prints on stdout, so a Get can be told
	// apart from an empty clipboard. The trailing newline must come back
	// unchanged: the adapter returns the tool's output as is.
	pasted = "pasted text\n"
)

var (
	waylandOnly = map[string]string{"WAYLAND_DISPLAY": "wayland-0"}
	x11Only     = map[string]string{"DISPLAY": ":0"}
	bothDisplay = map[string]string{"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0"}

	allTools = []string{"wl-copy", "wl-paste", "xclip", "xsel", "pbcopy", "pbpaste"}
)

// fakeTools is a directory of /bin/sh fake clipboard tools that is the whole
// PATH for one test. Each fake records its argv to <name>.argv (one argument
// per line) and its stdin to <name>.stdin, then prints pasted.
type fakeTools struct {
	t   *testing.T
	dir string
}

func newFakeTools(t *testing.T) *fakeTools {
	t.Helper()
	f := &fakeTools{t: t, dir: t.TempDir()}
	t.Setenv("PATH", f.dir)
	t.Cleanup(f.assertSecretNeverInArgv)
	return f
}

// install writes an executable fake that records its argv and then runs body.
// The fake restores a system PATH for itself, since its own PATH holds only
// fakes.
func (f *fakeTools) install(name, body string) {
	f.t.Helper()
	script := "#!/bin/sh\n" +
		"PATH=/usr/bin:/bin\n" +
		"for arg in \"$@\"; do printf '%s\\n' \"$arg\"; done > " + f.file(name+".argv") + "\n" +
		body + "\n"
	if err := os.WriteFile(filepath.Join(f.dir, name), []byte(script), 0o755); err != nil {
		f.t.Fatalf("install fake %s: %v", name, err)
	}
}

// recorders installs well-behaved fakes: each records its stdin and prints
// pasted.
func (f *fakeTools) recorders(names ...string) {
	f.t.Helper()
	for _, name := range names {
		f.install(name, "cat > "+f.file(name+".stdin")+"\nprintf '%s' '"+pasted+"'")
	}
}

// file is the quoted absolute path of a file in the fake directory, ready to
// paste into a script.
func (f *fakeTools) file(name string) string {
	return "'" + filepath.Join(f.dir, name) + "'"
}

func (f *fakeTools) ran(name string) bool {
	_, err := os.Stat(filepath.Join(f.dir, name+".argv"))
	return err == nil
}

func (f *fakeTools) argv(name string) []string {
	f.t.Helper()
	data, err := os.ReadFile(filepath.Join(f.dir, name+".argv"))
	if err != nil {
		f.t.Fatalf("%s did not run: %v", name, err)
	}
	return strings.Fields(string(data))
}

func (f *fakeTools) stdin(name string) string {
	f.t.Helper()
	data, err := os.ReadFile(filepath.Join(f.dir, name+".stdin"))
	if err != nil {
		f.t.Fatalf("%s recorded no stdin: %v", name, err)
	}
	return string(data)
}

func (f *fakeTools) assertOnlyRan(want string) {
	f.t.Helper()
	for _, name := range allTools {
		if name != want && f.ran(name) {
			f.t.Errorf("%s ran, want only %s", name, want)
		}
	}
}

func (f *fakeTools) assertNothingRan() {
	f.t.Helper()
	for _, name := range allTools {
		if f.ran(name) {
			f.t.Errorf("%s ran, want no tool to run", name)
		}
	}
}

// assertSecretNeverInArgv checks every recorded command line: the secret
// may only ever travel on stdin.
func (f *fakeTools) assertSecretNeverInArgv() {
	recorded, err := filepath.Glob(filepath.Join(f.dir, "*.argv"))
	if err != nil {
		f.t.Errorf("list argv files: %v", err)
		return
	}
	for _, path := range recorded {
		data, err := os.ReadFile(path)
		if err != nil {
			f.t.Errorf("read %s: %v", path, err)
			continue
		}
		if strings.Contains(string(data), secret) {
			f.t.Errorf("the secret appeared on the command line of %s", filepath.Base(path))
		}
	}
}

// killRecordedChild stops a background process whose pid a fake wrote to
// file, so a test does not leave a 30 s sleep behind.
func (f *fakeTools) killRecordedChild(file string) {
	data, err := os.ReadFile(filepath.Join(f.dir, file))
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

func envOf(vars map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		value, ok := vars[key]
		return value, ok
	}
}

func TestSetRunsTheToolForThePlatformWithTheTextOnStdin(t *testing.T) {
	tests := []struct {
		name      string
		goos      string
		env       map[string]string
		installed []string
		text      string
		wantTool  string
		wantArgv  []string
	}{
		{
			name: "wayland copies with wl-copy", goos: "linux", env: waylandOnly,
			installed: allTools, text: secret,
			wantTool: "wl-copy", wantArgv: nil,
		},
		{
			name: "wayland clears with wl-copy --clear", goos: "linux", env: waylandOnly,
			installed: allTools, text: "",
			wantTool: "wl-copy", wantArgv: []string{"--clear"},
		},
		{
			name: "wayland without wl-copy falls back to xclip", goos: "linux", env: bothDisplay,
			installed: []string{"wl-paste", "xclip", "xsel"}, text: secret,
			wantTool: "xclip", wantArgv: []string{"-selection", "clipboard", "-in"},
		},
		{
			name: "wayland without wl-paste falls back to xclip", goos: "linux", env: bothDisplay,
			installed: []string{"wl-copy", "xclip", "xsel"}, text: secret,
			wantTool: "xclip", wantArgv: []string{"-selection", "clipboard", "-in"},
		},
		{
			name: "x11 copies with xclip", goos: "linux", env: x11Only,
			installed: allTools, text: secret,
			wantTool: "xclip", wantArgv: []string{"-selection", "clipboard", "-in"},
		},
		{
			name: "x11 clears with xclip and empty stdin", goos: "linux", env: x11Only,
			installed: allTools, text: "",
			wantTool: "xclip", wantArgv: []string{"-selection", "clipboard", "-in"},
		},
		{
			name: "x11 without xclip copies with xsel", goos: "linux", env: x11Only,
			installed: []string{"xsel"}, text: secret,
			wantTool: "xsel", wantArgv: []string{"--clipboard", "--input"},
		},
		{
			name: "x11 without xclip clears with xsel and empty stdin", goos: "linux", env: x11Only,
			installed: []string{"xsel"}, text: "",
			wantTool: "xsel", wantArgv: []string{"--clipboard", "--input"},
		},
		{
			name: "freebsd uses the same table as linux", goos: "freebsd", env: x11Only,
			installed: allTools, text: secret,
			wantTool: "xclip", wantArgv: []string{"-selection", "clipboard", "-in"},
		},
		{
			name: "darwin copies with pbcopy whatever the display variables say", goos: "darwin", env: bothDisplay,
			installed: allTools, text: secret,
			wantTool: "pbcopy", wantArgv: nil,
		},
		{
			name: "darwin clears with pbcopy and empty stdin", goos: "darwin", env: nil,
			installed: []string{"pbcopy", "pbpaste"}, text: "",
			wantTool: "pbcopy", wantArgv: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakes := newFakeTools(t)
			fakes.recorders(tt.installed...)

			err := newForOS(tt.goos, envOf(tt.env)).Set(t.Context(), tt.text)

			if err != nil {
				t.Fatalf("Set = %v, want nil", err)
			}
			if got := fakes.argv(tt.wantTool); !slices.Equal(got, tt.wantArgv) {
				t.Errorf("%s argv = %q, want %q", tt.wantTool, got, tt.wantArgv)
			}
			if got := fakes.stdin(tt.wantTool); got != tt.text {
				t.Errorf("%s stdin = %q, want %q", tt.wantTool, got, tt.text)
			}
			fakes.assertOnlyRan(tt.wantTool)
		})
	}
}

func TestGetReturnsTheOutputOfThePasteToolForThePlatform(t *testing.T) {
	tests := []struct {
		name      string
		goos      string
		env       map[string]string
		installed []string
		wantTool  string
		wantArgv  []string
	}{
		{
			name: "wayland pastes with wl-paste --no-newline", goos: "linux", env: waylandOnly,
			installed: allTools,
			wantTool:  "wl-paste", wantArgv: []string{"--no-newline"},
		},
		{
			name: "wayland without wl-copy falls back to xclip", goos: "linux", env: bothDisplay,
			installed: []string{"wl-paste", "xclip"},
			wantTool:  "xclip", wantArgv: []string{"-selection", "clipboard", "-out"},
		},
		{
			name: "x11 pastes with xclip", goos: "linux", env: x11Only,
			installed: allTools,
			wantTool:  "xclip", wantArgv: []string{"-selection", "clipboard", "-out"},
		},
		{
			name: "x11 without xclip pastes with xsel", goos: "linux", env: x11Only,
			installed: []string{"xsel"},
			wantTool:  "xsel", wantArgv: []string{"--clipboard", "--output"},
		},
		{
			name: "darwin pastes with pbpaste", goos: "darwin", env: nil,
			installed: allTools,
			wantTool:  "pbpaste", wantArgv: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakes := newFakeTools(t)
			fakes.recorders(tt.installed...)

			got, err := newForOS(tt.goos, envOf(tt.env)).Get(t.Context())

			if err != nil {
				t.Fatalf("Get = %v, want nil", err)
			}
			if got != pasted {
				t.Errorf("Get = %q, want %q", got, pasted)
			}
			if argv := fakes.argv(tt.wantTool); !slices.Equal(argv, tt.wantArgv) {
				t.Errorf("%s argv = %q, want %q", tt.wantTool, argv, tt.wantArgv)
			}
			fakes.assertOnlyRan(tt.wantTool)
		})
	}
}

func TestMissingDisplayOrToolsGiveAnErrorAndRunNothing(t *testing.T) {
	const (
		noDisplay = "no clipboard available: WAYLAND_DISPLAY and DISPLAY are unset"
		noTool    = "no clipboard tool found; install wl-clipboard, xclip or xsel"
		noMacTool = "no clipboard tool found; pbcopy and pbpaste are required"
	)
	tests := []struct {
		name      string
		goos      string
		env       map[string]string
		installed []string
		want      string
	}{
		{name: "neither variable set", goos: "linux", env: nil, installed: allTools, want: noDisplay},
		{
			name: "both variables empty", goos: "linux",
			env:       map[string]string{"WAYLAND_DISPLAY": "", "DISPLAY": ""},
			installed: allTools, want: noDisplay,
		},
		{name: "wayland without any tool", goos: "linux", env: waylandOnly, installed: nil, want: noTool},
		{
			name: "wayland with only wl-copy and no DISPLAY", goos: "linux", env: waylandOnly,
			installed: []string{"wl-copy", "xclip", "xsel"}, want: noTool,
		},
		{name: "x11 without any tool", goos: "linux", env: x11Only, installed: []string{"wl-copy", "wl-paste"}, want: noTool},
		{name: "both variables without any tool", goos: "linux", env: bothDisplay, installed: nil, want: noTool},
		{name: "darwin without any tool", goos: "darwin", env: nil, installed: nil, want: noMacTool},
		{name: "darwin without pbpaste", goos: "darwin", env: nil, installed: []string{"pbcopy"}, want: noMacTool},
		{name: "darwin without pbcopy", goos: "darwin", env: nil, installed: []string{"pbpaste"}, want: noMacTool},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakes := newFakeTools(t)
			fakes.recorders(tt.installed...)
			cb := newForOS(tt.goos, envOf(tt.env))

			setErr := cb.Set(t.Context(), secret)
			got, getErr := cb.Get(t.Context())

			if setErr == nil || setErr.Error() != tt.want {
				t.Errorf("Set = %v, want %q", setErr, tt.want)
			}
			if getErr == nil || getErr.Error() != tt.want {
				t.Errorf("Get = %q, %v, want %q", got, getErr, tt.want)
			}
			fakes.assertNothingRan()
		})
	}
}

func TestNewRunsNothingAndToolsAreChosenAtEachCall(t *testing.T) {
	fakes := newFakeTools(t)
	lookups := 0
	lookupEnv := func(key string) (string, bool) {
		lookups++
		return envOf(x11Only)(key)
	}

	cb := New(lookupEnv)

	if cb == nil {
		t.Fatal("New returned nil")
	}
	if lookups != 0 {
		t.Errorf("New looked up %d environment variables, want none", lookups)
	}
	// Tools installed only after New are still found, on darwin and
	// elsewhere alike.
	fakes.recorders("xclip", "pbcopy", "pbpaste")
	if err := cb.Set(t.Context(), secret); err != nil {
		t.Fatalf("Set after installing tools = %v, want nil", err)
	}
}

func TestNewTouchesNoTool(t *testing.T) {
	fakes := newFakeTools(t)
	fakes.recorders(allTools...)

	_ = New(envOf(bothDisplay))

	fakes.assertNothingRan()
}

func TestAFailingToolIsReportedByNameAndExitStatusWithoutTheText(t *testing.T) {
	t.Run("set", func(t *testing.T) {
		fakes := newFakeTools(t)
		// The fake echoes the text it was given to stderr, as a tool's
		// diagnostics might.
		fakes.install("xclip", "cat >&2\nexit 3")

		err := newForOS("linux", envOf(x11Only)).Set(t.Context(), secret)

		assertToolFailure(t, err, "xclip")
	})
	t.Run("get", func(t *testing.T) {
		fakes := newFakeTools(t)
		fakes.install("xclip", "printf '%s' '"+secret+"' >&2\nprintf '%s' '"+secret+"'\nexit 3")

		got, err := newForOS("linux", envOf(x11Only)).Get(t.Context())

		assertToolFailure(t, err, "xclip")
		if got != "" {
			t.Errorf("Get returned %q alongside the error, want \"\"", got)
		}
	})
}

func assertToolFailure(t *testing.T, err error, tool string) {
	t.Helper()
	if err == nil {
		t.Fatal("got nil error, want the tool failure")
	}
	msg := err.Error()
	if !strings.Contains(msg, tool) || !strings.Contains(msg, "exit status 3") {
		t.Errorf("error = %q, want it to name %s and exit status 3", msg, tool)
	}
	if strings.Contains(msg, secret) {
		t.Errorf("error = %q contains the secret", msg)
	}
}

func TestSetReturnsAlthoughTheToolLeavesADaemonRunning(t *testing.T) {
	fakes := newFakeTools(t)
	// Like xclip and wl-copy: read the text, then leave a child behind that
	// inherits stdout and stderr and outlives the tool.
	fakes.install("xclip", "cat > "+fakes.file("xclip.stdin")+
		"\nsleep 30 &\necho $! > "+fakes.file("daemon.pid"))
	t.Cleanup(func() { fakes.killRecordedChild("daemon.pid") })
	cb := newForOS("linux", envOf(x11Only))

	done := make(chan error, 1)
	go func() { done <- cb.Set(context.WithoutCancel(t.Context()), secret) }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Set = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Set did not return within 5s while the daemon held its inherited streams")
	}
	if got := fakes.stdin("xclip"); got != secret {
		t.Errorf("xclip stdin = %q, want %q", got, secret)
	}
}

func TestGetIsBoundedWhenAChildKeepsTheOutputOpen(t *testing.T) {
	fakes := newFakeTools(t)
	fakes.install("xclip", "printf '%s' '"+pasted+"'\nsleep 30 &\necho $! > "+fakes.file("child.pid"))
	t.Cleanup(func() { fakes.killRecordedChild("child.pid") })
	cb := newForOS("linux", envOf(x11Only))
	cb.timeout = 200 * time.Millisecond

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = cb.Get(context.WithoutCancel(t.Context()))
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Get did not return within 3s although its timeout is 200ms")
	}
}

func TestSetFailsOnceTheAdapterTimeoutPasses(t *testing.T) {
	const timeout = 200 * time.Millisecond
	fakes := newFakeTools(t)
	fakes.install("xclip", "cat > "+fakes.file("xclip.stdin")+"\nexec sleep 30")
	cb := newForOS("linux", envOf(x11Only))
	cb.timeout = timeout

	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- cb.Set(context.WithoutCancel(t.Context()), secret) }()

	var err error
	select {
	case err = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Set did not return within 3s although its timeout is 200ms")
	}
	if elapsed := time.Since(start); elapsed < timeout {
		t.Errorf("Set returned after %v, before the %v timeout", elapsed, timeout)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Set = %v, want context.DeadlineExceeded", err)
	}
	if err != nil && !strings.Contains(err.Error(), "xclip") {
		t.Errorf("error = %q, want it to name xclip", err)
	}
}

func TestSetWithACancelledContextRunsNothing(t *testing.T) {
	fakes := newFakeTools(t)
	fakes.recorders(allTools...)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	err := newForOS("linux", envOf(x11Only)).Set(ctx, secret)

	if !errors.Is(err, context.Canceled) {
		t.Errorf("Set = %v, want context.Canceled", err)
	}
	fakes.assertNothingRan()
}
