# ADR 0005: Vault key envelope and unlock agent

Status: accepted (not yet implemented)

## Context
- Every command that reads or changes the vault asks for the master password and runs Argon2id (64 MiB, about a second). Several commands in a row mean typing the master password several times, which pushes users towards shorter master passwords or `--password-stdin` from a file. Both weaken the vault more than a short-lived cache would.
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
- v1 files still open with the master password. Any save of a v1 vault writes v2. Binaries that only know v1 reject a v2 file with the usual unlock error, since `decodeHeader` checks the version; there is no downgrade.
- The version token (ADR-0002, "Concurrent changes") is unchanged: the payload nonce is fresh on every save, so the file bytes still change on every commit.
- Bounds, the 64 MiB file cap and the uniform `ErrUnlock` (a wrong password, a wrong vault key and a tampered header look the same) carry over from ADR-0002.

### Core: a credential instead of a master password
- `internal/app` gains `VaultKey` (32 bytes, masked in `String`/`GoString`, `Wipe`, like `MasterPassword`) and `Credential`, which holds either a `MasterPassword` or a `VaultKey`.
- `VaultStore.Load` and `Save` take a `Credential`; `Create` keeps taking a `MasterPassword`. `Service.Open` takes a `Credential`, and `Session` exposes the vault key it opened (`Session.VaultKey()`), so `unlock` can hand it to the agent. `Session.ChangeMaster` keeps requiring that the session was opened with the master password.
- The core still imports no I/O; the architecture test is unchanged.

### The agent (a new driven adapter, `internal/adapters/agent`)
- The port is `cli.Agent`, declared in `internal/adapters/cli` beside `cli.Clipboard` (ADR-0004), because whether to use a cached key is a CLI decision, not a vault use case. `cli.Deps` gains it; tests pass an in-memory agent.
- The agent is the same binary run as a hidden `agent` subcommand, started detached by `unlock` when none is running (Windows `DETACHED_PROCESS`, elsewhere a new session). It holds vault keys in memory, indexed by the vault's resolved absolute path, and exits when it holds none.
- Commands:
  - `save_pwd unlock [--idle <duration>] [--max <duration>]` prompts for the master password (or reads it with `--password-stdin`), opens the vault, prints the exposure warning as other commands do, and gives the vault key to the agent. On a v1 vault it saves once to upgrade to v2 and says so on stderr. Defaults: idle 15m, max 8h. Accepted range: idle above 0 up to 8h, max above 0 up to 24h, idle not above max.
  - `save_pwd lock` tells the agent to wipe every key and exit. Locking a vault that is not unlocked succeeds.
- Other commands: `get`, `list`, `add`, `update` and `delete` ask the agent for the vault's key first. With a key that opens the vault, they run with no prompt and the idle timer restarts. With no agent, no key, or a key that fails (`ErrUnlock`, for example after a `passwd` in another terminal), they tell the agent to forget that vault and prompt as today.
- Never through the agent:
  - `init` (there is no key yet) and `passwd` (changing the master password must prove you know the current one, so a stolen key cannot lock the owner out). After a successful `passwd`, the CLI tells the agent to forget the vault.
  - Any command run with `--password-stdin`, so existing scripts behave exactly as before, and any command run with the new global `--no-agent`.
- Expiry: the agent wipes a key when its idle timeout or its maximum lifetime passes, on `lock`, and on Windows when the session is locked or logged off (`WTSRegisterSessionNotification`) or the machine is about to suspend (`PBT_APMSUSPEND`). On other systems only the timeouts apply.
- The agent never writes a key to disk, never logs one, and wipes each key buffer before dropping it.

### Transport and peer checks
- Windows: named pipe `\\.\pipe\save_pwd-agent-<user SID>`, created through `golang.org/x/sys/windows` with `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and a protected DACL that grants access to the current user only.
- Unix: a socket named `agent.sock` in a 0700 directory under `$XDG_RUNTIME_DIR/save_pwd/` (falling back to the vault's config directory), created with mode 0600.
- Both sides check the other end: the client checks that the pipe server's process (`GetNamedPipeServerProcessId`), or the socket peer's credentials (`SO_PEERCRED`, `getpeereid`), belongs to the same user before sending or accepting a key, and the agent does the same for each client. Why: the pipe namespace is shared by all accounts, so another user could create the pipe name first and collect keys sent by `unlock`.
- Protocol: length-prefixed messages of at most 4 KiB: `put(path, key, idle, max)`, `get(path)`, `forget(path)`, `lock()`. Any malformed message closes the connection.

### Threat model
- Unchanged: someone with a copy of the vault file still has to guess the master password against Argon2id. Other local accounts and remote hosts cannot reach the agent. Nothing secret is on disk beyond the vault file.
- Changed, accepted: while a vault is unlocked, any process running as the same user can ask the agent for the key and decrypt the whole vault, as it can with ssh-agent. Such a process could already record the master password as it is typed; what the agent adds is the time window, which the idle timeout, the maximum lifetime and the lock-on-screen-lock rule bound.
- Residual, accepted: a long-lived key in the agent's memory can reach the page file or the hibernation file. Locking on suspend narrows this. mlock and `VirtualLock` stay out of scope, as in ADR-0002.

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
