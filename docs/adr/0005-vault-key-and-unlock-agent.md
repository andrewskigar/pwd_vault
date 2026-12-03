# ADR 0005: Vault key envelope and unlock agent

Status: accepted (implemented)

## Context
- Every command that reads or changes the vault asks for the master password and runs Argon2id (then 64 MiB, meant as about a second; ADR-0008 now tunes it at `init`). Several commands in a row mean typing the master password several times, which pushes users towards shorter master passwords or `--password-stdin` from a file. Both weaken the vault more than a short-lived cache would.
- The goal is to unlock once and then run commands for a while without a prompt, without making the vault file easier to guess offline and without exposing it to other accounts.
- The current format (ADR-0002) cannot support this: `seal` picks a fresh salt on every save, so the Argon2id key changes with each save and only the master password can make the next one. Caching that key would let a cached session read the vault but never save it.
- Constraints carried over: no cgo, no new module in `go.mod` if `golang.org/x/sys` covers it, a core free of I/O (ADR-0001), and the master password never from argv or an environment variable.

## Decision

### Vault format v2: a random vault key, wrapped by the master password
- The **vault key** is 32 random bytes from `crypto/rand`, made by `init`. It encrypts the payload with XChaCha20-Poly1305 and stays the same across saves. The **wrapping key** is Argon2id(master password, salt, header params); it only encrypts the vault key.
- Header v2, big-endian, 134 bytes: the v1 fields up to and including the AEAD id (magic `SAVE_PWD`, format version `2`, unlock method, KDF id, time, memory, threads, 16-byte salt, AEAD id), then a 24-byte wrap nonce, the 48-byte wrapped vault key (32 bytes plus the 16-byte tag), and the 24-byte payload nonce. The bytes before the wrapped key are the wrap's associated data, so the params and salt cannot be swapped without breaking the wrap. The whole header is the payload's associated data, as in v1.
- Save with the vault key only: copies salt, params, wrap nonce and wrapped key unchanged and draws a fresh payload nonce. No Argon2id run, so `add`, `update` and `delete` get faster. Random 24-byte nonces under one key are safe for far more saves than any vault will see.
- Save with the master password (`passwd`, or any save that was unlocked with a prompt): also draws a fresh salt and wrap nonce and re-wraps under the store's current params, so a param upgrade still happens on ordinary saves, as in ADR-0002.
- `passwd` generates a **new vault key** as well as a new salt. A leaked vault key, and every copy held by the agent, stops working on the current file. As before, older copies of the file (backups, sync versions) keep the old password and the old key.
- Superseded (2026-11-29): format 1 support, `Store.Legacy()` and the upgrade on `unlock` were removed; there were no format 1 vaults in use. The two bullets about v1 below are history.
- v1 files still open with the master password. Any save of a v1 vault writes v2. Binaries that only know v1 reject a v2 file with the usual unlock error, since `decodeHeader` checks the version; there is no downgrade.
- The version token (ADR-0002, "Concurrent changes") is unchanged: the payload nonce is fresh on every save, so the file bytes still change on every commit.
- Bounds, the 64 MiB file cap and the uniform `ErrUnlock` (a wrong password, a wrong vault key and a tampered header look the same) carry over from ADR-0002.

### Core: a credential instead of a master password
- `internal/app` gains `VaultKey` (32 bytes, masked in `String`/`GoString`, `Wipe`, like `MasterPassword`) and `Credential`, which holds either a `MasterPassword` or a `VaultKey`.
- `VaultStore.Load` and `Save` take a `Credential`; `Create` keeps taking a `MasterPassword`. `Service.Open` takes a `Credential`, and `Session` exposes the vault key it opened (`Session.VaultKey()`), so `unlock` can hand it to the agent. `Session.ChangeMaster` keeps requiring that the session was opened with the master password.
- The core still imports no I/O; the architecture test is unchanged.

### The agent (a new driven adapter, `internal/adapters/agent`)
- The port is `cli.Agent`, declared in `internal/adapters/cli` beside `cli.Clipboard` (ADR-0004). `cli.Deps` gains it; tests pass an in-memory agent.
  - Superseded in part: the "cached key first, forget it on `ErrUnlock`, else the master password" policy moved into the core as `app.Service.Unlock(ctx, cache, vault, master)`, with the port `app.KeyCache` (`Get`, `Forget`), which `cli.Agent` embeds beside `Put` and `Lock`. Why: the policy is a use case any driving adapter needs, and in the core it is tested against in-memory fakes. The CLI keeps only what is about the filesystem and its flags: whether the agent may be asked (`--password-stdin`, `--no-agent`) and the index (`agentPath`). A session `Unlock` opened with a prompted master password owns it, and `Session.Wipe` clears it with the key.
- The agent is the same binary run as a hidden `agent` subcommand, started detached by `unlock` when none is running (Windows `DETACHED_PROCESS`, elsewhere a new session). It holds vault keys in memory, indexed by the vault's resolved absolute path, and exits when it holds none.
- Commands:
  - `save_pwd unlock [--idle <duration>] [--max <duration>]` prompts for the master password (or reads it with `--password-stdin`), opens the vault, prints the exposure warning as other commands do, and gives the vault key to the agent. (Until 2026-11-29 it also upgraded a v1 vault to v2; format 1 support is gone.) Defaults: idle 15m, max 8h. Accepted range: idle above 0 up to 8h, max above 0 up to 24h, idle not above max.
  - `save_pwd lock` tells the agent to wipe every key and exit. Locking a vault that is not unlocked succeeds.
- Other commands: `get`, `list`, `add`, `update` and `delete` (and later `rename`, `import` and shell completion) ask the agent for the vault's key first. With a key that opens the vault, they run with no prompt and the idle timer restarts. With no agent, no key, or a key that fails (`ErrUnlock`, for example after a `passwd` in another terminal), they tell the agent to forget that vault and prompt as today.
- Never through the agent:
  - `init` (there is no key yet) and `passwd` (changing the master password must prove you know the current one, so a stolen key cannot lock the owner out). `export`, added later, follows `passwd`: a plain-text copy of everything needs the master password (ADR-0007). After a successful `passwd`, the CLI tells the agent to forget the vault.
  - Any command run with `--password-stdin`, so existing scripts behave exactly as before, and any command run with the new global `--no-agent`.
- Expiry: the agent wipes a key when its idle timeout or its maximum lifetime passes, on `lock`, and on Windows when the session is locked or logged off (`WTSRegisterSessionNotification`) or the machine is about to suspend (`PBT_APMSUSPEND`). On other systems only the timeouts apply.
- The agent never writes a key to disk, never logs one, and wipes each key buffer before dropping it.

### Transport and peer checks
- Windows: named pipe `\\.\pipe\save_pwd-agent-<user SID>`, created through `golang.org/x/sys/windows` with `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and a protected DACL that grants access to the current user only.
- Unix: a socket named `agent.sock` in a 0700 directory under `$XDG_RUNTIME_DIR/save_pwd/` (falling back to the vault's config directory), created with mode 0600.
- Both sides check the other end: the client checks that the pipe server's process (`GetNamedPipeServerProcessId`), or the socket peer's credentials (`SO_PEERCRED`, `getpeereid`), belongs to the same user before sending or accepting a key, and the agent does the same for each client. Why: the pipe namespace is shared by all accounts, so another user could create the pipe name first and collect keys sent by `unlock`.
- Protocol: length-prefixed messages of at most 4 KiB: `put(path, key, idle, max)`, `get(path)`, `forget(path)`, `lock()`, and later `status(path)`. Any malformed message closes the connection.

### Threat model
- Unchanged: someone with a copy of the vault file still has to guess the master password against Argon2id. Other local accounts and remote hosts cannot reach the agent. Nothing secret is on disk beyond the vault file.
- Changed, accepted: while a vault is unlocked, any process running as the same user can ask the agent for the key and decrypt the whole vault, as it can with ssh-agent. Such a process could already record the master password as it is typed; what the agent adds is the time window, which the idle timeout, the maximum lifetime and the lock-on-screen-lock rule bound.
- Residual, accepted: a long-lived key in the agent's memory can reach the page file or the hibernation file. Locking on suspend narrows this. mlock and `VirtualLock` stay out of scope, as in ADR-0002. Superseded in part by [ADR-0009](0009-agent-keys-in-locked-memory.md): the agent now locks the pages that hold its keys, so only hibernation, or a lock the OS refuses, still reaches disk.

## Implementation notes
Recorded once the decision was built. Where a note differs from the Decision above, the note describes the code.

### Core and format
- `VaultStore` has a fourth method, `Rekey(ctx, next MasterPassword, v) (VaultKey, error)`. (Since ADR-0006 the port also has `Seal` and `Open`, `Create` takes no vault, and `Rekey` returns the re-sealed vault with the key.) `Session.ChangeMaster` (`passwd`) uses it to write the vault under a new random vault key wrapped by `next`; it returns the new key and wipes the old key's buffer. Why: `Save` keeps the store's key by design, so a new key gets its own method instead of a mode of `Save`. A failed `Rekey` leaves the session on the old password and key.
- `Load` returns the vault key with the vault. The store, the `Session` and that `VaultKey` share one buffer. `Session.Wipe` zeroes it: every command defers it. Once the store's key is wiped, every save by that store, with a vault key or a master password, returns `ErrUnlock` and writes nothing. Why: sealing under a zeroed key would write a vault the real key no longer opens.
- `Credential` defines `String` and `GoString` itself (`********`), because `fmt` does not call the methods of unexported fields. The zero `Credential` is `ErrUnlock`. `ChangeMaster` on a session opened with a vault key returns `ErrMasterRequired` before anything is written. `Session` also gained `List`, `Rewrite` (an unchanged save; removed with format 1) and `Wipe`.
- (Removed 2026-11-29 with format 1.) - `encfile.Store.Legacy()` is true only after a successful `Load` of a v1 file that no save has rewritten. The CLI reads it through its own `legacyReporter` interface, by type assertion like `Exposed()` (ADR-0002), so the port does not carry it. `unlock` then calls `Session.Rewrite` and prints `save_pwd: note: upgraded vault at <path> to format 2; older save_pwd versions cannot open it`. A vault key never opens a v1 file (`ErrUnlock`, no KDF run).

### CLI
- The agent index is `filepath.Abs` of the vault path, then `filepath.EvalSymlinks` when the file exists. On Windows, `EvalSymlinks` also returns each component as it is spelled on disk, so every case spelling of an existing vault (`C:\Vault\v.db`, `c:\vault\v.db`) shares one index (`TestAgentIndexIgnoresTheCaseOfAWindowsPath`).
- With a key from the agent, `ErrUnlock` makes the command tell the agent to forget the vault and prompt; any other error (a vanished file) is reported without a prompt.
- `passwd` tells the agent to forget the vault only when the agent is allowed, that is without `--password-stdin` and `--no-agent`, so those runs never contact it (the Decision said "after a successful `passwd`" without exception). A stale key left behind is forgotten on its next failed use.
- `unlock --no-agent` and `lock --no-agent` are usage errors. `unlock` reports agent failures as `could not start or reach the unlock agent: <reason>` and `lock` as `could not reach the unlock agent: <reason>`, both exit 1. Durations print in short form (`15m`, `8h`, `1h30m`).

### Protocol (`internal/adapters/agent/protocol.go`)
- One request and one answer per connection, then the connection closes.
- Each message is a frame: a 4-byte big-endian length `n`, `1 <= n <= 4096`, then `n` bytes.
- Request: an op byte, then its fields. `put = 1`: a `uint16` path length, the UTF-8 path, the 32-byte key, then idle and max as `int64` nanoseconds. `get = 2`, `forget = 3` and (added later) `status = 5`: path length and path. `lock = 4`: nothing.
- Answer: a status byte, `0` ok or `1` no key. An ok answer to `get` is followed by the 32-byte key; an ok answer to `status` by the idle and maximum time left as `int64` nanoseconds (the idle one capped at the maximum), and a status neither restarts the idle timer nor counts as a use. `status` backs `save_pwd status`; `forget` also backs `lock --vault`.
- The agent closes the connection unanswered on a length of 0 or above 4096, a truncated frame, an unknown op, missing or trailing bytes, an empty or non-UTF-8 path, put durations outside idle (0, 8h], max (0, 24h] or idle above max, and a request not complete within 5 s. Frame and key buffers are wiped on both ends.

### Agent lifetime
- The agent stops, wiping every key, when its keyring empties after holding a key (expiry, `forget` of the last key), on `lock`, on a wipe event, when its context ends, and 10 s after start if it never received a key (the start grace). Why the grace: an agent started by an `unlock` that then failed must not linger.
- Expired keys are swept every second, and `get` checks expiry itself, so an expired key is never handed out between sweeps.
- An agent that has decided to stop closes new connections unanswered, so it never takes a key it is about to wipe. The client treats a connection closed before any answer like "not running": `Put` waits until the old agent no longer answers, starts a new one and re-dials every 50 ms for up to 5 s.

### Windows
- Every pipe instance uses `PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED`, `PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS`, unlimited instances and the protected SDDL `D:P(A;;GA;;;<user SID>)`; the first adds `FILE_FLAG_FIRST_PIPE_INSTANCE`. Overlapped I/O on the runtime poller gives the 5 s deadlines (cancelled with `CancelIoEx`).
- The client opens the pipe with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, so a server squatting on the name can identify the client but never impersonate it.
- Peer checks both ways: the client calls `GetNamedPipeServerProcessId` and the agent `GetNamedPipeClientProcessId`; each then opens the process (`PROCESS_QUERY_LIMITED_INFORMATION`) and its token (`TOKEN_QUERY`) and requires `EqualSid` with the current user.
- Detached start: `CreateProcess` of `<exe> agent` with `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`, no inherited handles, `STARTF_USESTDHANDLES` with no standard handles, and the executable's directory as the working directory. The agent holds nothing of the terminal open, and Ctrl+C or closing the terminal does not reach it.
- Session and power events come to a hidden top-level window that is never shown, on a locked OS thread with its own message loop, registered with `WTSRegisterSessionNotification(NOTIFY_FOR_THIS_SESSION)`. `WTS_SESSION_LOCK`, `WTS_SESSION_LOGOFF` and `PBT_APMSUSPEND` wipe every key and stop the agent; unlock, logon and resume are ignored. Why not a message-only window: Windows does not broadcast `WM_POWERBROADCAST` to message-only windows.

### Unix (linux, darwin, freebsd)
- The socket is `agent.sock` in `$XDG_RUNTIME_DIR/save_pwd/` when the variable is set and absolute, else in `os.UserConfigDir()/save_pwd/`, the default vault's directory whatever `--vault` says (the Decision said "the vault's config directory").
- The directory is created 0700 with an explicit chmod. An existing one that is a symlink, not a directory, not owned by the current uid or with any group or other bit makes both `Serve` and the client's dial fail closed; it is never repaired. The socket is chmodded 0600 after listening.
- A stale socket (connection refused) is removed before listening; a live one makes `Serve` fail. Known limitation: two agents starting at the same instant can both remove a stale socket, and the one whose new socket the other removed is unreachable; it exits after the 10 s start grace, or when a key it already received expires.
- Peer credentials: `SO_PEERCRED` on linux, `LOCAL_PEERCRED` (xucred, the mechanism behind `getpeereid`) on darwin and freebsd. The peer uid must equal `os.Getuid()`.
- Detached start: `exec.Command(exe, "agent")` with `Setsid`, standard streams on `/dev/null`, working directory `/`, then `Process.Release`.
- There are no wipe events; only the timeouts and `lock` apply.
- Every other OS gets a stub: `Put` and `Get` return `ErrUnsupported` (so `unlock` exits 1), `Forget` and `Lock` succeed, and `Serve` returns `ErrUnsupported`. Every other command falls back to the prompt.

### Executable pinning
- The agent answers `get` only for a client whose executable file is the one now at the agent's own executable path (`ServerConfig.CheckKeyReader`, `runsExecutable`). File identity (`os.SameFile` of both stats, taken at each check) is compared, not path text, so another spelling of the path and a binary upgraded in place match, while a copy elsewhere or any other program does not. A refused `get` is answered "no key" without touching the keyring, so the key is neither forgotten nor its idle timer restarted, and the client prompts.
- `put`, `forget`, `lock` and `status` are not pinned: they cannot leak a key, and `lock` must keep working from another save_pwd build.
- Finding the client's executable: Windows `GetNamedPipeClientProcessId` then `QueryFullProcessImageName`; Linux the `SO_PEERCRED` pid, then `os.Stat("/proc/<pid>/exe")`, which reaches the file even if it was deleted or replaced; macOS `LOCAL_PEERPID`, then the `kern.procargs2` sysctl. FreeBSD has no check, because `golang.org/x/sys/unix` exposes no peer pid for a local socket.
- Threat model: a speed bump, not a boundary. A process running as the same user can still run `save_pwd get` or start save_pwd and pass it a connection (on Linux, fork, keep the socket and exec save_pwd in the connecting process). It stops a program that just connects to the endpoint and reads 32 bytes. On Linux, a non-dumpable client's `/proc/<pid>/exe` is hidden from other processes, so such a client gets no key; real clients are dumpable, and the agent's own hardening affects only the agent.

### Crash dumps
Added after the security review flagged (LOW) that a crash could write the agent's vault keys to disk.
- `serveOn` (`internal/adapters/agent/serve.go`), which serves both the socket and the pipe, runs `harden()` (`internal/adapters/agent/harden*.go`) before it listens, so no key reaches a process that could still dump. The step is a package variable, `harden`, so tests can see when it runs and make it fail.
- Linux: `prctl(PR_SET_DUMPABLE, 0)`, then `setrlimit(RLIMIT_CORE, {0, 0})`. Why both: with a `core_pattern` that pipes to systemd-coredump or apport, the kernel does not enforce a core limit of 0 itself, but it never dumps a process that is not dumpable. The flag also stops same-user `ptrace` without `CAP_SYS_PTRACE`. The agent never calls `execve`, which would set the flag again. The hard limit is lowered too, so the process cannot raise it again.
- darwin and freebsd: `setrlimit(RLIMIT_CORE, {0, 0})`. FreeBSD's `procctl(PROC_TRACE_CTL, PROC_TRACE_CTL_DISABLE)` is not called because `golang.org/x/sys/unix` has no wrapper for it. A raw `syscall` would need the `idtype_t`/`id_t` ABI handled for each architecture (the 64-bit `id_t` is passed differently on 32-bit ones), which is not worth it for a debugger-attach defence against the same user, who can already ask the agent for the key.
- Failure fails closed: if `harden()` returns an error, `Serve` returns it before it creates a socket or pipe. The detached agent's error goes nowhere (its streams are `/dev/null` or absent), so `unlock` reports `could not start or reach the unlock agent` after its 5 s re-dial and exits 1, and other commands prompt. Lowering a limit and clearing the dumpable flag do not fail on a working kernel, so in practice this only covers seccomp sandboxes that deny the call.
- Windows: `SetErrorMode` with `SEM_NOGPFAULTERRORBOX` added to the current mode. It cannot fail. Why this is enough: a Go program does not reach Windows Error Reporting on a panic or a fatal error. It prints a trace and exits with code 2. Only `GOTRACEBACK=crash` or `wer` makes the runtime raise `RaiseFailFastException`. The runtime sets `SEM_NOGPFAULTERRORBOX` at start (`preventErrorDialogs`) and clears it only for `GOTRACEBACK=wer` (`enableWER`, `runtime/signal_windows.go`), which is how Go itself keeps WER, and so its dumps, out. The agent inherits the environment of whoever ran `unlock`, so it sets the flag again. This rests on reading the Go runtime source, not on a crash test: such a test would have to configure WER `LocalDumps` in the registry or send a report.
- Windows, rejected: `WerAddExcludedApplication` writes a lasting registry entry by executable name (every `save_pwd.exe`, kept after uninstall), a standing change outside the process. The `WerSetFlags` flags (`NO_UI`, `NOHEAP`, `QUEUE`) shape a report but do not cancel it, and `NO_UI` is already set by the runtime.
- Not covered on any OS: a process running as the same user that dumps the agent on purpose (Task Manager, `procdump`, a root debugger). It could also ask the agent for the key, so the threat model is unchanged.
- Tests: `harden_test.go` checks that a client gets `ErrNotRunning` while the hardening runs, that the hardening runs once and a `Put` succeeds after it, and that a failing hardening makes `Serve` return its error with nothing listening. On Unix, `TestServeTurnsCrashDumpsOff` re-runs the test binary as a probe: it raises its soft core limit, runs the production `Serve`, and reports `PR_GET_DUMPABLE` (Linux) and `RLIMIT_CORE` before and after. Verified in Docker `golang:1.27` (before: `dumpable=1 core=unlimited/unlimited`, after: `dumpable=0 core=0/0`). On Windows, `TestServeTurnsWindowsErrorReportingOff` clears the flag as `GOTRACEBACK=wer` would and checks that `Serve` sets it again.

## Considered options
- **Shell mode** (`save_pwd shell`, unlock once inside one process): no new attack surface and no format change, but it does not help across terminals or for scripts. Deferred, not rejected; it can be added on top of `app.Session` at any time.
- **Session token in an environment variable** (like Bitwarden's `BW_SESSION`): no daemon, limited to one terminal, but child processes inherit it, the expiry is honoured only by our own code, and it bends the rule against secrets in environment variables.
- **Windows DPAPI or Credential Manager cache**: simple, but any process running as the user can decrypt it at any time and can ignore the expiry, so in practice it means "remember forever".
- **Agent holds the master password**: rejected. The password is worth more than the vault key: people reuse it, and it would let the holder run `passwd`.
- **Agent decrypts and answers queries, so the key never leaves it**: rejected. A same-user caller could still list and fetch every entry, so the exposure is the same, and the crypto would move out of `encfile` into a second place.
- **Lower Argon2id cost**: rejected. It weakens the vault file against offline guessing.
- **Windows Hello gate** (PIN or fingerprint instead of the master password on each unlock): deferred. It needs the vault key envelope from this ADR and can wrap the vault key a second time later.

## Consequences
- Format version 2 and a new header layout. Vaults upgrade on their first save with a new binary; older binaries cannot open upgraded vaults.
- Mutating commands run with the vault key skip Argon2id and save in milliseconds.
- `VaultStore` changes signature (`Credential`), so the in-memory test store and every `Service`/`Session` call site change with it.
- New commands `unlock` and `lock`, a new global flag `--no-agent`, a new adapter `internal/adapters/agent`, and a new hidden `agent` subcommand. The README's security section needs the threat model above.
