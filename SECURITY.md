# Security

How nook protects your passwords, and what it does not protect against.
The full design is in the [ADRs](docs/adr/); commands are described in the
[command reference](docs/commands.md).

## Reporting a vulnerability

Please report security problems privately, through GitHub's
[private vulnerability reporting](https://github.com/andrewskigar/nook/security/advisories/new),
not in a public issue. Include the nook version (`nook --version`),
your OS and the steps to reproduce.

## Security model

The full design is in
[ADR-0002: vault file format and cryptography](docs/adr/0002-vault-file-format-and-crypto.md)
and, for the vault key and the unlock agent,
[ADR-0005: vault key envelope and unlock agent](docs/adr/0005-vault-key-and-unlock-agent.md).
In short:

- **Encryption**: the entries are encrypted with XChaCha20-Poly1305 under a
  random 32-byte vault key, made by `init`. The master password does not
  encrypt the entries: a key derived from it with Argon2id (tuned at `init` so one
  derivation takes about a second there, at least 3 passes and 64 MiB, and
  never lowered by later saves; [ADR-0008](docs/adr/0008-argon2-calibration.md))
  only wraps (encrypts) the vault key.
- **Key file** (optional, [ADR-0011](docs/adr/0011-key-file-unlock.md)): a
  vault made with `init --key-file PATH` also needs that file. The Argon2id
  output is combined with the file's SHA-256 through HKDF-SHA256 before it
  wraps the vault key, so a stolen vault file is useless without the key file,
  however weak the master password. A wrong key file is the same unlock error
  as a wrong password.
- **Per-entry encryption** ([ADR-0006](docs/adr/0006-per-entry-sealing.md)):
  inside the encrypted payload, each entry's password and notes are sealed
  again, separately, under a key derived for that entry (HKDF-SHA256 of the
  vault key and the entry's random id) and bound to the entry and the field.
  A command decrypts only the secrets it prints or copies: `list` decrypts
  none, a masked `get` decrypts the notes it shows but not the password, and
  only `--show`, `--field password`, `--copy`, `export` and `audit` decrypt
  passwords; `audit` only compares them in memory and prints none.
  Decrypted secrets are kept in byte buffers that are wiped after use, never
  in Go strings. `passwd` draws a new vault key and re-encrypts every secret,
  so a leaked old key opens nothing in the current file.
- **Authenticated header**: the file starts with a 134-byte header: the
  `NOOK_VLT` marker, the format version, the unlock method, KDF and AEAD ids,
  Argon2id parameters, salt, the wrap nonce, the wrapped
  vault key (32 bytes plus a 16-byte tag) and the payload nonce. The bytes
  before the wrapped key are the wrap's associated data and the whole header is
  the payload's, so tampering with any of it fails decryption.
- **Bounded header**: Argon2id parameters are checked before the KDF runs
  (time 1-16, memory at most 256 MiB, threads 1-16), and files over 64 MiB are
  rejected, so a forged file cannot make nook allocate unbounded memory.
- **Fresh payload nonce on every save; fresh salt when saved with the master
  password.** A save made with the vault key (an unlocked vault) keeps the
  salt, parameters and wrapped key and runs no Argon2id. A save made with the
  master password also draws a fresh salt and wrap nonce and uses the stronger
  of the stored Argon2id parameters and the defaults, field by field, so the
  cost `init` chose is never lowered. `passwd` also makes a new vault key, so
  an older key, in the agent or leaked, no longer opens the vault.
- **Atomic, durable saves**: each save writes a temp file in the same
  directory, fsyncs it and renames it over the vault, then makes the rename
  itself durable: on Unix it syncs the directory (best effort: some
  filesystems refuse, and the save has already taken effect), on Windows the
  rename is write-through. A crash or power loss leaves the old vault or the
  new one, never a mix; once that sync succeeds, a finished save is not
  rolled back. A new vault is created exclusively (`O_EXCL`), so `init` never
  overwrites an existing file.
- **Owner-only permissions**, applied before any data is written:
  - Windows: a protected DACL (no inherited entries) granting full control to
    the current user and SYSTEM only.
  - Elsewhere: mode `0600` for the file and `0700` for the vault directory.
  - Only the vault's own directory, and only if nook created it, gets
    owner-only rights; existing directories are left untouched.
- **Exposure warning**: after the master password or the agent's vault key
  unlocks the vault, `get`, `list`, `audit`, `add`, `update`, `delete`,
  `rename`, `import`, `export`, `passwd` and `unlock` print one
  `nook: warning: ...` line
  on stderr if other accounts can read the vault file (for example after a
  copy, a restore from backup or a sync tool):
  - Windows: the file's DACL has an allow entry for anyone other than you,
    SYSTEM and BUILTIN\Administrators (inherited or explicit).
  - Elsewhere: the mode has any group or other bit set (`mode & 077`).
  - The warning is all it does: stdout, the exit code and the result are
    unchanged, and read commands never change the file. The next command that
    saves (any `add`, `update`, `delete`, `rename`, `import` or `passwd`)
    rewrites the file owner-only. On
    Unix you can also run the `chmod 600` the warning names.
  - A wrong master password shows only the usual unlock error, never the
    warning.
- **Symlinks**: if the vault path is a symlink, saves follow it and replace the
  target, so the link survives (useful for vaults kept in a synced folder).
- **No secrets on the command line**: the master password and entry passwords
  never come from arguments or environment variables. They are read from a
  hidden terminal prompt or from stdin with `--password-stdin`. Notes can be
  given on the command line with `--notes`, but `--notes-stdin` keeps them off
  it: they are read from the next stdin line or a hidden `Notes: ` prompt.
- **Ctrl+C, SIGTERM or SIGHUP** aborts the command: the terminal is
  restored, the secret typed so far is wiped and nothing is saved. The exit
  code is 130 for Ctrl+C, 143 for SIGTERM and 129 for SIGHUP. On Windows,
  closing the console window, logging off or shutting down counts as SIGTERM
  and also restores the console.
- **Concurrent changes are merged or refused, never lost**: a command that
  changes the vault saves only if the file is still the one it unlocked. If
  another nook process saved in between, the command reloads the vault and,
  when the entry it changes is exactly as it first saw it, applies its change
  on top and saves again (up to three tries). If that entry itself changed, it
  saves nothing and exits 1.
- **Masked output**: `get` masks the password, in the block and in `--json`,
  unless you pass `--show` or ask for `--field password`; `list` never shows
  passwords, and `list --json` carries neither passwords nor notes.
- **Clipboard**: `get --copy` puts the password (or, with `--field`, that
  field) on the clipboard without printing it and clears it automatically
  after `--clear-after` (30 s by default, at most 10 minutes; it cannot be
  turned off) or at once on Ctrl+C, SIGTERM or SIGHUP. It clears only if the
  clipboard still holds what it copied, so something you copied since is kept; an unreadable clipboard is
  cleared anyway. On Windows the copy is excluded from clipboard history
  (Win+V), cloud clipboard sync and clipboard monitors. Design:
  [ADR-0004](docs/adr/0004-clipboard-copy.md).
- **Wiping**: secret byte buffers (master password, key file bytes and
  digest, typed and generated entry passwords, notes read from stdin or a
  prompt, decrypted passwords and notes, derived and per-entry keys, vault
  key) are zeroed as soon as they are no
  longer needed. See [Limitations](#limitations) for what Go cannot
  wipe.
- **Uniform unlock error**: a wrong master password, a wrong or stale vault key
  and a corrupted or tampered file give the same message.
- **Terminal output**: the styled view `get` and `list` show on a terminal
  replaces control characters in stored text (an imported username, URL or
  note) with U+FFFD, so stored data cannot send escape sequences to your
  terminal. Piped output, `--json` and `--field` print values exactly.
- **Unlock agent** (`unlock`, `lock` and `status`):
  - What it holds: `unlock` hands the vault key, never the master password, to
    a background nook process. The agent keeps it in memory only, indexed
    by the vault's absolute path with symlinks resolved. It never writes a key
    to disk, never prints or logs one, and zeroes each key buffer before
    dropping it.
  - When it forgets: after the idle timeout since the last `unlock` or command
    (`--idle`, default 15m, at most 8h), after the maximum lifetime since the
    `unlock` (`--max`, default 8h, at most 24h), on `lock`, and on Windows when
    the session is locked or logged off or the machine is about to suspend. An
    expired key is never handed out, even between the agent's once-a-second
    sweeps. The agent exits when it holds no key, and within 10 s if it never
    gets one.
  - Who can reach it on Windows: a named pipe
    `\\.\pipe\nook-agent-<your user SID>` with a protected DACL that
    grants only you. Remote clients are rejected, and the agent refuses to
    start if someone else created the pipe first. The client opens the pipe at
    identification level only, so whoever serves it cannot impersonate you.
  - Who can reach it on Linux, macOS and FreeBSD: a socket `agent.sock`, mode
    `0600`, in a `0700` directory: `$XDG_RUNTIME_DIR/nook/` when
    `XDG_RUNTIME_DIR` is set and absolute, otherwise `nook` in the user
    config directory (the default vault's folder). If that directory is a
    symlink, not a directory, owned by another user or open to group or
    others, the agent does not listen and the client does not connect;
    nook never repairs it.
  - Peer checks both ways: before it sends anything, the client checks that
    the process at the other end runs as you (on Windows through the pipe
    server's process token; on Unix through `SO_PEERCRED` on Linux and
    `LOCAL_PEERCRED` on macOS and FreeBSD), and the agent checks each client
    the same way before it reads a byte. Another account could otherwise
    create the endpoint first and collect the keys `unlock` sends.
  - Executable pinning: the agent hands a key (answers `get`) only to a client
    whose executable file is its own, compared by file identity
    (`QueryFullProcessImageName` on Windows, `/proc/<pid>/exe` on Linux,
    `kern.procargs2` on macOS); a refused client gets "no key" and prompts.
    `put`, `forget`, `lock` and `status` are open to any of your processes.
    FreeBSD has no such check.
  - No crash dumps: before it listens, the agent stops its memory from going
    into a crash dump. On Linux it turns off its dumpable flag
    (`PR_SET_DUMPABLE`) and sets its core file limit to 0. On macOS and
    FreeBSD it sets its core file limit to 0. On Windows it keeps Windows
    Error Reporting out (`SEM_NOGPFAULTERRORBOX`), even when the agent was
    started with `GOTRACEBACK=wer`. If this fails on Linux, macOS or FreeBSD,
    the agent does not start and `unlock` exits 1.
  - Protocol: one length-prefixed request and one answer per connection, each
    at most 4 KiB. A malformed or oversize request, or one that is not
    complete within 5 s, only closes that connection.
  - Threat model, unchanged: someone with a copy of the vault file still has
    to guess the master password against Argon2id. Other local accounts and
    remote hosts cannot reach the agent. Nothing secret is on disk beyond the
    vault file.
  - Threat model, changed and accepted: while a vault is unlocked, a process
    running as you can get the key and decrypt the whole vault, as with
    ssh-agent: pinning stops it from simply reading the key, but it can run
    nook itself. Such a process could already record the master password
    as you type it; what the agent adds is the time window, which the idle
    timeout, the maximum lifetime and the Windows lock and suspend wipe bound.
  - Locked memory: the agent keeps its keys in pages it locks in RAM
    (`mlock`, or `VirtualLock` on Windows), so they are not written to swap
    or the page file. Locking is best effort: where the OS refuses (a
    memory-lock limit), the agent still runs and holds the keys unlocked
    ([ADR-0009](docs/adr/0009-agent-keys-in-locked-memory.md)).
  - Threat model, residual and accepted: hibernation writes all memory,
    locked pages included, to the hibernation file. The wipe on suspend
    narrows this on Windows.
  - Opting out: `--password-stdin` and `--no-agent` keep every command but
    `unlock`, `lock` and `status` away from the agent, and `init`, `passwd`
    and `export` never use its key.

## Limitations

These are accepted trade-offs, documented in
[ADR-0002](docs/adr/0002-vault-file-format-and-crypto.md),
[ADR-0005](docs/adr/0005-vault-key-and-unlock-agent.md),
[ADR-0006](docs/adr/0006-per-entry-sealing.md),
[ADR-0008](docs/adr/0008-argon2-calibration.md),
[ADR-0009](docs/adr/0009-agent-keys-in-locked-memory.md),
[ADR-0010](docs/adr/0010-totp-codes-from-notes.md) and
[ADR-0011](docs/adr/0011-key-file-unlock.md):

- Names, usernames, URLs and dates are not secret: every command decrypts
  them, as immutable Go strings that cannot be wiped. Passwords and notes are
  decrypted only when printed or copied, into buffers that are wiped, but a few
  paths still make string copies: `get --json` (`encoding/json` needs
  strings), `get --copy` (the clipboard takes text), `export` (CSV), values
  given as flags or read from an import file, and the clipboard read-back.
  Those copies may linger in the heap, and from there in swap or crash dumps,
  until the memory is reused.
- `encoding/json` intermediate copies, the `bufio` buffer holding
  `--password-stdin` lines and library internals (Argon2 working memory, the
  AEAD key schedule) are not cleared.
- No `mlock` or swap protection for a command's own secrets; only the
  agent's held keys are locked in RAM.
- `get --show`, `get --field password` and `get --json --show` print the
  secret to stdout by design.
- The plain format (`get` into a pipe or file, and `--field`) prints stored
  text exactly, control characters included, because scripts rely on exact
  values. Viewing such output in a terminal (`nook get x | cat`) lets text from
  an untrusted import send escape sequences; the styled terminal view and
  `--json` do not.
- A TOTP secret kept in an entry's notes (for `get --field totp`) puts both
  factors in one vault: whoever opens it, with the master password or the
  agent's key while unlocked, gets the password and the codes. Keep the
  second factor in a separate authenticator where that matters
  ([ADR-0010](docs/adr/0010-totp-codes-from-notes.md)).
- Values given as flags (`--username`, `--url`, `--notes`) are visible in shell
  history, in `ps` output and in the Windows process command line. Only notes
  have a way around it (`--notes-stdin`); a URL with tokens belongs in notes.
  Notes read with `--notes-stdin` stay in a wiped byte buffer until sealed.
- Entry passwords, usernames, URLs and notes must be valid UTF-8 (exit 2
  otherwise): usernames and URLs are stored as JSON text, and passwords and
  notes must print, copy and export exactly. On Windows, a flag value with an
  unpaired UTF-16 surrogate reaches nook already turned into U+FFFD by the
  Go runtime, so it cannot be detected and is stored as U+FFFD.
- A vault created on a fast machine has a high Argon2id cost (up to 16 passes
  and 256 MiB), so unlocking it with the master password on a much slower
  machine takes longer than a second. There is no command to lower the cost.
- `passwd` re-encrypts only the vault file at the vault path. Older copies of
  it (backups, sync-folder versions, snapshots, a copy on another machine)
  still open with the old master password, and `passwd` does not touch them.
  If the old password leaked, delete or re-create those copies too.
- Losing the key file of a vault that uses one loses the vault, exactly like
  forgetting the master password; keep a copy of it apart from the vault
  ([ADR-0011](docs/adr/0011-key-file-unlock.md)).
- While a vault is unlocked, a process running as you can still get the
  vault key, as with ssh-agent: the agent hands keys only to clients that run
  its own executable file, but such a process can run `nook get` itself,
  or start nook and hand it a connection. The check only stops programs
  that connect to the agent and read a key directly. `lock`, `--idle` and
  `--max` bound the window. On FreeBSD the agent cannot tell which program a
  client runs and hands keys to any process of yours.
- The agent hands keys only to the nook executable file it was started
  from. Another nook build (a copy elsewhere, or `go run`) cannot read
  them and asks for the master password instead; `lock`, which any of your
  processes may send, then `unlock` with that build switches over. Upgrading
  nook in place keeps working. On Linux, a client that is not dumpable
  (for example one run setuid) cannot be identified and gets no key.
- The vault key in the agent's memory can reach the hibernation file, and
  the page file or swap too if the OS refuses to lock its page (for example
  under a low `RLIMIT_MEMLOCK`); the agent does not report a refused lock.
- The agent keeps itself out of crash dumps, but a process running as you can
  still dump its memory on purpose: Task Manager's "Create dump file" or
  `procdump` on Windows, or a debugger as root or with `CAP_SYS_PTRACE` on
  Linux. Such a process could also simply ask the agent for the key. On
  macOS and FreeBSD, a debugger that runs as you can still attach to the
  agent.
- The agent wipes its keys when the session is locked or logged off or the
  machine suspends on Windows only. On Linux, macOS and FreeBSD only the
  timeouts and `lock` apply.
- Unix systems other than Linux, macOS and FreeBSD (for example OpenBSD and
  NetBSD) have no unlock agent: `unlock` exits 1 and every other command asks
  for the master password as usual.
- Without `XDG_RUNTIME_DIR` (macOS, and Linux sessions that do not set it), the
  agent's socket lives in the `nook` folder of the user config directory,
  which also holds the default vault. That folder must be yours alone (mode
  `0700`); if it is not, `unlock` fails until you `chmod 700` it.
- On Unix, two agents started at the same instant while a crashed agent's
  socket is still there can both remove it; the agent whose new socket was
  removed is unreachable and exits after 10 s (or when a key it was already
  given expires). Run `unlock` again if a command still prompts.
- `status` and `lock --vault` work on one vault at a time; there is no way
  to list every vault the agent holds.
- On volumes without ACL support (FAT/exFAT) on Windows, the vault is written
  without an ACL.
- The exposure warning only reports: read commands (`get`, `list`) never
  chmod or rewrite the vault, so it keeps warning until a command saves or
  you fix the permissions yourself. Only the vault file is judged, not the
  permissions of its directory. On FAT/exFAT, or when the mode or ACL cannot
  be read, there is no warning.
- Hardlinks and Windows junctions are not handled specially. The symlink target
  is resolved once per save, so retargeting it mid-save requires write access to
  the vault directory, which is outside the threat model.
- The `view it with` hint printed by `add --generate` and `update --generate`
  is safe to paste in POSIX shells for any name; in PowerShell for any name
  except quoted names containing `'` or a typographic single quote (these are
  rejected by `get`, nothing runs); and in cmd.exe only for bare or
  double-quoted names.
- Vaults written with more than 256 MiB of Argon2 memory do not open (nook
  never writes such vaults).
- Concurrent changes are detected and merged, not prevented: there is no
  file lock. Only the entries a command changes are compared (one for `add`,
  `update` and `delete`, both names for `rename`, every imported name for
  `import`), so a concurrent change to another field of the same entry is
  still a conflict, never merged.
  A save compares the file with the one it unlocked just before replacing it, so
  another process that saves in the few microseconds between that check and
  the rename can still be overwritten. The check compares the file's bytes
  only: if another process changes the vault and the file is then restored to
  exactly the bytes this command unlocked (from a backup or by a sync tool),
  the save goes ahead.
  Read-only commands (`get`, `list`) are not re-checked.
- `get --copy` clears the clipboard only while the process runs. A second
  Ctrl+C, SIGTERM or SIGHUP during the countdown, SIGKILL, a crash or a power
  loss leave the password on the clipboard until something else replaces it.
- Clipboard managers and clipboard history on macOS and Linux (for example
  KDE Klipper, GNOME extensions, Maccy, Alfred) are not told to skip the copy,
  so they may keep their own copy of the password; some even put the previous
  item back after nook clears the clipboard. Only Windows clipboard
  history, cloud sync and monitors are excluded.
- On Linux and the BSDs, `get --copy` needs a graphical session
  (`WAYLAND_DISPLAY` or `DISPLAY`) and one of `wl-clipboard`, `xclip` or
  `xsel`. It does not work over plain SSH or on a text console.
- The read-back and the clear are two steps, so if you copy something else in
  the few milliseconds between them, the clear wipes that instead.
- The clipboard read-back is a Go string that cannot be wiped, and on Windows
  the system frees the clipboard memory without zeroing it.
- Argon2 key derivation cannot be interrupted. A Ctrl+C, SIGTERM or SIGHUP
  during it takes effect when it finishes; a second one stops the process at
  once. The same holds for a SIGTERM or SIGHUP during the `delete` y/N
  question, which is read with the terminal in its normal mode: it takes effect
  when the answer is read.

