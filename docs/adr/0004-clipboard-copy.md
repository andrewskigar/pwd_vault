# ADR 0004: Clipboard copy with auto-clear

Status: accepted

## Context
- To paste a password into a login form, users ran `get --show` and selected the password by hand. It then stayed in the terminal scrollback and on the clipboard indefinitely.
- `get <name> --copy [--clear-after <duration>]` puts the password on the clipboard without printing it and clears it again. The behaviour was fixed by human decisions 10-14 of the usability run (2026-11-21): masked block plus a stderr notice, our own adapter with no new module, clear anyway when the clipboard cannot be read back, a blocking countdown instead of a detached helper, and `--clear-after` with a 30 s default and a range above 0 up to 10m.
- Constraints: no cgo (`CGO_ENABLED=0` on the dev host, cross-compilation for windows, linux and darwin), no new module in `go.mod`, and a core that stays free of I/O (ADR-0001).

## Decision

### The port lives in `cli`, not the core
- Copying is presentation, not a vault use case, so `internal/app` and `internal/domain` gain nothing. The port is `cli.Clipboard` (`Set(ctx, text) error`, `Get(ctx) (string, error)`, where `Set` with `""` clears), declared in `internal/adapters/cli` beside the other consumer-defined ports.
- `cli.Deps` gains two required ports: `Clipboard`, and `After func(time.Duration) <-chan time.Time`, which times the countdown. `cmd/save_pwd/main.go` wires `clipboard.New(os.LookupEnv)` and `time.After`. Tests pass an in-memory clipboard and an `After` that returns a test-controlled channel, so no test sleeps and no test touches the real clipboard.
- `internal/architecture_test.go` is unchanged: `os/exec`, `unsafe` and `golang.org/x/sys/windows` appear only in the new driven adapter `internal/adapters/clipboard`.

### Mechanism per OS (`internal/adapters/clipboard`)
One public API on every OS: `New(lookupEnv) *System`, `(*System).Set`, `(*System).Get`. `New` never fails and runs nothing.
- Windows (`clipboard_windows.go`): Win32 through `golang.org/x/sys/windows.NewLazySystemDLL` (`user32.dll`, `kernel32.dll`), with `runtime.LockOSThread` around each call. `OpenClipboard(NULL)` is retried 10 times, 20 ms apart, stopping early when the context is done, because another program may hold the clipboard for a moment. `Set` empties the clipboard, places the registered formats `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory` (DWORD 0) and `CanUploadToCloudClipboard` (DWORD 0) first, then the text as `CF_UNICODETEXT` in a `GlobalAlloc(GMEM_MOVEABLE)` block, so the text is never on the clipboard without the exclusions. That keeps it out of Win+V history, cloud clipboard sync and clipboard monitors. The UTF-16 buffer is cleared after the copy. `Set("")` is `EmptyClipboard` only. `Get` reads `CF_UNICODETEXT`; no text gives `""`.
- macOS and Linux/BSD (`clipboard_exec.go`, `//go:build !windows`): the platform's clipboard tools through `exec.LookPath` and `exec.CommandContext`, each run bounded by 5 s inside the adapter. Tools are chosen at each call from the environment and `PATH`.
  - darwin: `pbcopy` (set and clear with empty stdin) and `pbpaste`.
  - Elsewhere: with `WAYLAND_DISPLAY` set and both installed, `wl-copy`, `wl-copy --clear` and `wl-paste --no-newline`; otherwise, with `DISPLAY` set, `xclip -selection clipboard -in`/`-out`, else `xsel --clipboard --input`/`--output`. No display variable, or no tool, is an error naming what to install.
  - The text goes only on stdin, never in argv. Stdout and stderr of the set tool stay nil, because xclip and wl-copy fork a daemon that serves the selection and an inherited pipe would keep `Wait` from returning. Tool stderr is discarded and errors name only the tool and its exit status, so no error can echo the text.
  - `wl-copy --sensitive`, KDE's `x-kde-passwordManagerHint` and macOS `org.nspasteboard.ConcealedType` are not used: support differs by version, and detecting it would mean parsing help output.

### Clear policy (`internal/adapters/cli/copy.go`)
All policy is in one platform-neutral file, tested at `cli.Execute` on every host:
1. `fetchEntry` unlocks the vault and finds the entry; the master password is wiped when it returns. Unlock failures, a missing vault and a missing entry never reach the clipboard.
2. A password that contains a NUL or is invalid UTF-8 is refused (exit 1, "use --field password"): `CF_UNICODETEXT` ends at a NUL and the tools or UTF-16 would replace invalid bytes, so the copy would read back as "changed" and never be cleared. Entry passwords are valid UTF-8 by construction (`domain.NewPassword` rejects anything else when it is entered; see ADR-0002), so a stored password can reach this check only through a NUL byte. The invalid-UTF-8 half of `copyable` stays as defence in depth, and the `errUncopyable` wording is unchanged.
3. A context cancelled before the copy returns at once, clipboard untouched.
4. `Set(password)`. A failure with a live context exits 1 (`copy to clipboard: ...`) with nothing printed and nothing to clear.
5. The masked block goes to stdout and the notice to stderr, then `select` on `After(clearAfter)` and `ctx.Done()`.
6. The clear runs on `context.WithTimeout(context.WithoutCancel(ctx), 5s)`, so a signal cannot cancel it and a stuck clipboard cannot hang the exit. It reads the clipboard back and compares in constant time (`subtle.ConstantTimeCompare`), ignoring one trailing newline on each side because `pbpaste` and `wl-paste` may add or drop one. Same text, or an unreadable clipboard (with a warning), is cleared with `Set("")` and reported as `Clipboard cleared.`; different text is left alone with a note. A clear failure exits 1 (`could not clear clipboard: ...`).
7. Exit 0 after the countdown, or `ctx.Err()` after a cancellation, which `Execute` maps to 130, 143 or 129.
- Invariant: once `Set` may have put the password on the clipboard (including when the context was cancelled during `Set`, or the stdout write failed), every return goes through step 6 first.
- Invariant: the password reaches only `Clipboard.Set` and the compare; never stdout, stderr or an error string.
- `--copy` is a usage error with `--field`, `--json` or `--show`; `--clear-after` without `--copy`, or outside (0, 10m], is a usage error. No value turns the clear off.

### Signals
The countdown uses the context `main` gets from `cli.NotifyTermination`, which the first Ctrl+C, SIGTERM or SIGHUP cancels with cause `SignalError`. The clear then runs at once, and `save_pwd: interrupted` follows `Clipboard cleared.`. `NotifyTermination` releases its handler after the first signal, so a second signal kills the process without clearing: the user's escape hatch if the clear itself hangs (it is capped at 5 s anyway). A clear failure after a signal exits 1, not 130/143/129, because the user must learn the password is still on the clipboard.

## Alternatives rejected
- `github.com/atotto/clipboard`: pure Go and BSD-3, but a new module (and `govulncheck` surface), apparently unmaintained, no context or timeout, and it cannot mark data as excluded from Windows clipboard history.
- `golang.design/x/clipboard`: needs cgo on macOS and Linux, which breaks `CGO_ENABLED=0` and cross-compilation.
- `clip.exe`: no read-back, no history or cloud exclusion, code-page and trailing-newline quirks.
- PowerShell `Set-Clipboard`: 0.3-1 s start-up per call and no history exclusion.
- A detached helper process that clears later: the secret would be handed to a second, hidden process; it needs per-OS detach flags and has no clean signal story. The blocking countdown is simpler and gives Ctrl+C clearing.
- Adapter-owned policy (Design It Twice options A "`CopyFor`" and C "`ClearIfUnchanged`", `research/design-it-twice.md` of the run): the clear rules would be repeated per backend in build-tagged code this Windows host cannot run for macOS and Linux, the CLI fakes would have to re-implement them, and option A cannot print between the copy and the wait. Option B, the two-primitive port with the policy in `cli`, won.

## Consequences and limits
- The process stays in the foreground for the countdown. SIGKILL, a second signal, a crash or a power loss leave the password on the clipboard.
- The read-back and the clear are two steps: text copied in the milliseconds between them is cleared instead. Closing that gap (possible only on Windows, inside one `OpenClipboard` session) was left out.
- Clipboard managers and history on macOS and Linux are not told to skip the copy and may keep it, and some restore the previous item after the clear. Only Windows history, cloud sync and monitors are excluded.
- Linux and the BSDs need a graphical session and `wl-clipboard`, `xclip` or `xsel`.
- Secret handling (ADR-0002): the master password is wiped before the copy; the read-back is an unwipeable Go string; Windows frees the clipboard block without zeroing it. Since ADR-0006 the password is opened from its sealed form only for the copy, and `Clipboard.Set` receives it as one string copy, which cannot be wiped either.
- The Windows real-clipboard test runs only with `SAVE_PWD_TEST_CLIPBOARD=1`, and the exec backend's tests run on Unix (Docker on the dev host) with fake tools on `PATH`; macOS is vet-only.

## Later: copying another field

`get --copy --field F` copies field `F` (for example the username) instead of
the password, through the same countdown and clear-if-ours. It prints no
block on stdout, so copied notes never reach the screen, and it opens only
the secret it copies (ADR-0006). An empty value is refused, because copying
"" would only empty the clipboard. `--copy` with `--json` or `--show` stays a
usage error.
