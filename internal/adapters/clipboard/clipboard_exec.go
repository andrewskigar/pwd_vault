//go:build !windows

package clipboard

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// runTimeout bounds each run of a clipboard tool, so a tool that hangs (an
// unreachable display, a stuck selection owner) cannot hang the caller.
const runTimeout = 5 * time.Second

var (
	errNoDisplay = errors.New("no clipboard available: WAYLAND_DISPLAY and DISPLAY are unset")
	errNoTool    = errors.New("no clipboard tool found; install wl-clipboard, xclip or xsel")
	errNoMacTool = errors.New("no clipboard tool found; pbcopy and pbpaste are required")
)

// System is the operating system clipboard as plain text, without cgo.
type System struct {
	goos      string
	lookupEnv func(key string) (string, bool)
	timeout   time.Duration
}

// New returns the clipboard for the running OS. lookupEnv is consulted on
// Linux/BSD to choose between Wayland and X11 tools, and is ignored on
// macOS. Tools are looked up at each call, so New cannot fail and runs
// nothing.
func New(lookupEnv func(key string) (string, bool)) *System {
	return newForOS(runtime.GOOS, lookupEnv)
}

// newForOS returns the clipboard as it behaves on goos, so the macOS tool
// table can be exercised on any Unix.
func newForOS(goos string, lookupEnv func(key string) (string, bool)) *System {
	return &System{goos: goos, lookupEnv: lookupEnv, timeout: runTimeout}
}

// Set puts text on the clipboard; Set with "" clears it. The text reaches
// the tool only on stdin.
func (s *System) Set(ctx context.Context, text string) error {
	tools, err := s.tools()
	if err != nil {
		return err
	}
	inv := tools.setText
	if text == "" {
		inv = tools.clearText
	}

	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	cmd := s.command(ctx, inv)
	cmd.Stdin = strings.NewReader(text)
	// Stdout and Stderr stay nil (/dev/null): xclip and wl-copy fork a
	// daemon that serves the selection, and a pipe it inherited would keep
	// Wait from returning until that daemon exits.
	if err := cmd.Run(); err != nil {
		return runFailure(ctx, inv.tool, err)
	}
	return nil
}

// Get returns the clipboard text exactly as the paste tool prints it.
func (s *System) Get(ctx context.Context) (string, error) {
	tools, err := s.tools()
	if err != nil {
		return "", err
	}
	inv := tools.getText

	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	cmd := s.command(ctx, inv)
	var out strings.Builder
	cmd.Stdout = &out
	// Stderr stays nil, so the tool's diagnostics never reach this process
	// and cannot leak the clipboard text into an error.
	if err := cmd.Run(); err != nil {
		return "", runFailure(ctx, inv.tool, err)
	}
	return out.String(), nil
}

// command prepares inv under ctx. WaitDelay also bounds the wait for the
// output pipes, which a child left behind by the tool could hold open after
// the tool itself has exited or been killed.
func (s *System) command(ctx context.Context, inv invocation) *exec.Cmd {
	cmd := exec.CommandContext(ctx, inv.path, inv.args...)
	cmd.WaitDelay = s.timeout
	return cmd
}

// runFailure describes a failed run by tool name and exit status only: the
// tool's own output may echo the clipboard text.
func runFailure(ctx context.Context, tool string, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("%s did not finish: %w", tool, ctxErr)
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return fmt.Errorf("%s failed: %s", tool, exitErr.ProcessState)
	}
	return fmt.Errorf("run %s: %w", tool, err)
}

// invocation is one run of a clipboard tool: the name errors report, the
// resolved executable and its arguments.
type invocation struct {
	tool string
	path string
	args []string
}

// toolset is how one platform sets, clears and reads the clipboard.
type toolset struct {
	setText   invocation
	clearText invocation
	getText   invocation
}

// tools chooses the platform's clipboard tools from the current environment
// and PATH.
func (s *System) tools() (toolset, error) {
	if s.goos == "darwin" {
		return macTools()
	}
	return s.displayTools()
}

func macTools() (toolset, error) {
	pbcopy, copyFound := lookPath("pbcopy")
	pbpaste, pasteFound := lookPath("pbpaste")
	if !copyFound || !pasteFound {
		return toolset{}, errNoMacTool
	}
	set := invocation{tool: "pbcopy", path: pbcopy}
	return toolset{
		setText:   set,
		clearText: set,
		getText:   invocation{tool: "pbpaste", path: pbpaste},
	}, nil
}

// displayTools prefers Wayland's tools when a Wayland session is present and
// both are installed, then X11's xclip, then xsel.
func (s *System) displayTools() (toolset, error) {
	wayland := s.isSet("WAYLAND_DISPLAY")
	x11 := s.isSet("DISPLAY")
	if !wayland && !x11 {
		return toolset{}, errNoDisplay
	}
	if wayland {
		if tools, ok := waylandTools(); ok {
			return tools, nil
		}
	}
	if x11 {
		if tools, ok := x11Tools(); ok {
			return tools, nil
		}
	}
	return toolset{}, errNoTool
}

func waylandTools() (toolset, bool) {
	wlCopy, copyFound := lookPath("wl-copy")
	wlPaste, pasteFound := lookPath("wl-paste")
	if !copyFound || !pasteFound {
		return toolset{}, false
	}
	return toolset{
		setText:   invocation{tool: "wl-copy", path: wlCopy},
		clearText: invocation{tool: "wl-copy", path: wlCopy, args: []string{"--clear"}},
		getText:   invocation{tool: "wl-paste", path: wlPaste, args: []string{"--no-newline"}},
	}, true
}

// x11Tools clears by setting empty text, which both xclip and xsel accept.
func x11Tools() (toolset, bool) {
	if xclip, found := lookPath("xclip"); found {
		set := invocation{tool: "xclip", path: xclip, args: []string{"-selection", "clipboard", "-in"}}
		return toolset{
			setText:   set,
			clearText: set,
			getText:   invocation{tool: "xclip", path: xclip, args: []string{"-selection", "clipboard", "-out"}},
		}, true
	}
	if xsel, found := lookPath("xsel"); found {
		set := invocation{tool: "xsel", path: xsel, args: []string{"--clipboard", "--input"}}
		return toolset{
			setText:   set,
			clearText: set,
			getText:   invocation{tool: "xsel", path: xsel, args: []string{"--clipboard", "--output"}},
		}, true
	}
	return toolset{}, false
}

func (s *System) isSet(key string) bool {
	value, ok := s.lookupEnv(key)
	return ok && value != ""
}

func lookPath(tool string) (string, bool) {
	path, err := exec.LookPath(tool)
	return path, err == nil
}
