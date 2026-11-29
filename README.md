# save_pwd

save_pwd is a command-line password vault. It keeps all your credentials in one
encrypted file, unlocked by a single master password. Each entry has a name, a
kind (`site`, `card`, `note` or `other`), a username, a password, a URL, notes,
created and updated timestamps and an optional expiry date. Names keep the case
you type but are unique and looked up case-insensitively, so `GitHub` and
`github` are the same entry.

Domain vocabulary is defined in [CONTEXT.md](CONTEXT.md).

## Contents

- [Security model](#security-model)
- [Install](#install)
- [Vault location](#vault-location)
- [Quick start](#quick-start)
- [Command reference](#command-reference)
- [Scripting](#scripting)
- [Exit codes and errors](#exit-codes-and-errors)
- [Limitations](#limitations)
- [Development](#development)
- [License](#license)

## Security model

The full design is in
[ADR-0002: vault file format and cryptography](docs/adr/0002-vault-file-format-and-crypto.md)
and, for format 2 and the unlock agent,
[ADR-0005: vault key envelope and unlock agent](docs/adr/0005-vault-key-and-unlock-agent.md).
In short:

- **Encryption**: the entries are encrypted with XChaCha20-Poly1305 under a
  random 32-byte vault key, made by `init`. The master password does not
  encrypt the entries: a key derived from it with Argon2id (64 MiB by default)
  only wraps (encrypts) the vault key.
- **Authenticated header**: the file starts with a 134-byte header, format 2:
  KDF and AEAD ids, Argon2id parameters, salt, the wrap nonce, the wrapped
  vault key (32 bytes plus a 16-byte tag) and the payload nonce. The bytes
  before the wrapped key are the wrap's associated data and the whole header is
  the payload's, so tampering with any of it fails decryption.
- **Format 1 vaults** (a 62-byte header, entries encrypted with the Argon2id
  key directly) still open with the master password. The first command that
  saves one, or `unlock`, rewrites it as format 2; there is no way back.
- **Bounded header**: Argon2id parameters are checked before the KDF runs
  (time 1-16, memory at most 256 MiB, threads 1-16), and files over 64 MiB are
  rejected, so a forged file cannot make save_pwd allocate unbounded memory.
- **Fresh payload nonce on every save; fresh salt when saved with the master
  password.** A save made with the vault key (an unlocked vault) keeps the
  salt, parameters and wrapped key and runs no Argon2id. A save made with the
  master password also draws a fresh salt and wrap nonce and uses the current
  Argon2id parameters. `passwd` also makes a new vault key, so an older key, in
  the agent or leaked, no longer opens the vault.
- **Atomic saves**: each save writes a temp file in the same directory, fsyncs
  it and renames it over the vault. A new vault is created exclusively
  (`O_EXCL`), so `init` never overwrites an existing file.
- **Owner-only permissions**, applied before any data is written:
  - Windows: a protected DACL (no inherited entries) granting full control to
    the current user and SYSTEM only.
  - Elsewhere: mode `0600` for the file and `0700` for the vault directory.
  - Only the vault's own directory, and only if save_pwd created it, gets
    owner-only rights; existing directories are left untouched.
- **Exposure warning**: after the master password or the agent's vault key
  unlocks the vault, `get`, `list`, `add`, `update`, `delete`, `passwd` and
  `unlock` print one `save_pwd: warning: ...` line
  on stderr if other accounts can read the vault file (for example after a
  copy, a restore from backup or a sync tool):
  - Windows: the file's DACL has an allow entry for anyone other than you,
    SYSTEM and BUILTIN\Administrators (inherited or explicit).
  - Elsewhere: the mode has any group or other bit set (`mode & 077`).
  - The warning is all it does: stdout, the exit code and the result are
    unchanged, and read commands never change the file. The next command that
    saves (any `add`, `update`, `delete` or `passwd`) rewrites the file owner-only. On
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
  another save_pwd process saved in between, the command reloads the vault and,
  when the entry it changes is exactly as it first saw it, applies its change
  on top and saves again (up to three tries). If that entry itself changed, it
  saves nothing and exits 1.
- **Masked output**: `get` masks the password, in the block and in `--json`,
  unless you pass `--show` or ask for `--field password`; `list` never shows
  passwords, and `list --json` carries neither passwords nor notes.
- **Clipboard**: `get --copy` puts the password on the clipboard without
  printing it and clears it automatically after `--clear-after` (30 s by
  default, at most 10 minutes; it cannot be turned off) or at once on Ctrl+C,
  SIGTERM or SIGHUP. It clears only if the clipboard still holds that
  password, so something you copied since is kept; an unreadable clipboard is
  cleared anyway. On Windows the copy is excluded from clipboard history
  (Win+V), cloud clipboard sync and clipboard monitors. Design:
  [ADR-0004](docs/adr/0004-clipboard-copy.md).
- **Wiping**: secret byte buffers (master password, typed and generated entry
  passwords, derived key, vault key, decrypted plaintext) are zeroed as soon as
  they are no longer needed. See [Limitations](#limitations) for what Go cannot
  wipe.
- **Uniform unlock error**: a wrong master password, a wrong or stale vault key
  and a corrupted or tampered file give the same message.
- **Unlock agent** (`unlock` and `lock`):
  - What it holds: `unlock` hands the vault key, never the master password, to
    a background save_pwd process. The agent keeps it in memory only, indexed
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
    `\\.\pipe\save_pwd-agent-<your user SID>` with a protected DACL that
    grants only you. Remote clients are rejected, and the agent refuses to
    start if someone else created the pipe first. The client opens the pipe at
    identification level only, so whoever serves it cannot impersonate you.
  - Who can reach it on Linux, macOS and FreeBSD: a socket `agent.sock`, mode
    `0600`, in a `0700` directory: `$XDG_RUNTIME_DIR/save_pwd/` when
    `XDG_RUNTIME_DIR` is set and absolute, otherwise `save_pwd` in the user
    config directory (the default vault's folder). If that directory is a
    symlink, not a directory, owned by another user or open to group or
    others, the agent does not listen and the client does not connect;
    save_pwd never repairs it.
  - Peer checks both ways: before it sends anything, the client checks that
    the process at the other end runs as you (on Windows through the pipe
    server's process token; on Unix through `SO_PEERCRED` on Linux and
    `LOCAL_PEERCRED` on macOS and FreeBSD), and the agent checks each client
    the same way before it reads a byte. Another account could otherwise
    create the endpoint first and collect the keys `unlock` sends.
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
  - Threat model, changed and accepted: while a vault is unlocked, any process
    running as you can ask the agent for the key and decrypt the whole vault,
    as with ssh-agent. Such a process could already record the master password
    as you type it; what the agent adds is the time window, which the idle
    timeout, the maximum lifetime and the Windows lock and suspend wipe bound.
  - Threat model, residual and accepted: a long-lived key in the agent's
    memory can reach the page file, swap or the hibernation file. The wipe on
    suspend narrows this on Windows; `mlock` and `VirtualLock` are out of
    scope.
  - Opting out: `--password-stdin` (except with `unlock`) and `--no-agent`
    never contact the agent, and `init` and `passwd` never use its key.

## Install

Release binaries for Linux, macOS, Windows and FreeBSD (amd64 and arm64)
are on the GitHub releases page. Before you trust one with your passwords,
check it:

```sh
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify save_pwd_v1.2.3_linux_amd64 --repo andrewskigar/pwd_vault
```

The attestation proves the file was built by this repository's release
workflow from the tagged commit. The builds are also reproducible: from a
clean checkout of the tag, `scripts/build-release.sh v1.2.3 dist` with the
toolchain `go.mod` names gives byte-identical files, so `dist/SHA256SUMS`
matches the published one. Each release also carries a CycloneDX SBOM
(`save_pwd_<version>.cdx.json`).

From a clone of this repository:

```sh
go install ./cmd/save_pwd
```

or build a binary in the current directory:

```sh
go build -o save_pwd ./cmd/save_pwd
```

`go.mod` declares `go 1.27` with `toolchain go1.27.4`; a recent Go downloads
that toolchain automatically. The version string defaults to `dev` and can be
set at build time:

```sh
go build -ldflags "-X main.version=1.0.0" -o save_pwd ./cmd/save_pwd
save_pwd --version
# save_pwd version 1.0.0
```

### Windows

The build needs no C compiler. Name the output `save_pwd.exe`: Windows does
not run a file without the extension.

```powershell
go build -o save_pwd.exe ./cmd/save_pwd
.\save_pwd.exe --version
```

`go install ./cmd/save_pwd` puts `save_pwd.exe` in `%USERPROFILE%\go\bin`
(or `$(go env GOPATH)\bin`); add that folder to `PATH` to run `save_pwd` from
anywhere. A release build can also drop local paths and debug info:

```powershell
go build -trimpath -ldflags "-s -w -X main.version=1.0.0" -o save_pwd.exe ./cmd/save_pwd
```

To build for another OS from Windows, set `GOOS` for that one build:

```powershell
$env:GOOS = "linux"; go build -o save_pwd ./cmd/save_pwd; Remove-Item Env:GOOS
```

`.gitignore` excludes `save_pwd` and `save_pwd.exe` at the repository root, so
a local build is never committed.

## Vault location

The vault path is chosen in this order:

1. `--vault PATH`
2. the `SAVE_PWD_VAULT` environment variable (an empty value counts as unset)
3. the default, `save_pwd/vault.db` inside the user config directory
   (`os.UserConfigDir()`):

| OS      | Default vault path                                                      |
|---------|-------------------------------------------------------------------------|
| Windows | `%AppData%\save_pwd\vault.db`                                           |
| macOS   | `~/Library/Application Support/save_pwd/vault.db`                       |
| Linux   | `$XDG_CONFIG_HOME/save_pwd/vault.db`, or `~/.config/save_pwd/vault.db`  |

`generate` does not use a vault, so it ignores all of these.

## Quick start

Interactively (needs a terminal; prompts go to stderr and input is hidden):

```console
$ save_pwd init
Master password:
Repeat master password:
Created vault at /home/alice/.config/save_pwd/vault.db
$ save_pwd add github --username alice --url https://github.com
Master password:
Entry password:
Repeat entry password:
Added "github"
$ save_pwd get github
Master password:
Name:     github
...
```

The master password must be at least 8 characters; 12 or more is recommended.

To type it once for a series of commands, unlock the vault first:

```console
$ save_pwd unlock
Master password:
Unlocked vault at /home/alice/.config/save_pwd/vault.db; it locks after 15m idle or 8h at most.
$ save_pwd get github
Name:     github
...
$ save_pwd lock
All vaults locked.
```

## Command reference

Every vault command accepts the global flags:

| Flag               | Meaning                                                              |
|--------------------|----------------------------------------------------------------------|
| `--vault string`   | path of the vault file                                               |
| `--password-stdin` | read the master password from the first line of stdin instead of prompting |
| `--no-agent`       | never use the unlock agent; always ask for the master password (a usage error with `unlock` and `lock`) |
| `-h`, `--help`     | help for the command                                                 |
| `-v`, `--version`  | print the version (root command only): `save_pwd version dev`        |

The examples below use `--password-stdin` with the obviously fake master
password `correct-horse-demo` so that the output shown is exactly what the
binary prints. Interactively, drop `--password-stdin` and the `printf`; with
the vault [unlocked](#unlock), `get`, `list`, `add`, `update`, `delete`,
`rename` and `import` then ask for no master password at all.

### init

Create a new encrypted vault. No command-specific flags.

```console
$ printf '%s\n' correct-horse-demo | save_pwd init --password-stdin
Created vault at /tmp/demo/vault.db
$ printf '%s\n' correct-horse-demo | save_pwd init --password-stdin
save_pwd: vault already exists at /tmp/demo/vault.db
```

Interactively, the master password is asked for twice. A master password
shorter than 8 characters fails with
`save_pwd: master password must be at least 8 characters`.

A master password of 8-11 characters still creates the vault and exits 0, but
`init` then prints a warning to stderr. Stdout is unchanged, and the same
applies with `--password-stdin`. Characters are counted, not bytes. At 12 or
more characters, nothing is printed.

```console
$ printf '%s\n' demo-pw1 | save_pwd init --password-stdin
Created vault at /tmp/demo/vault.db
save_pwd: warning: a 8-character master password is weak; use at least 12
```

### add

`save_pwd add <name> [flags]`: add an entry. Its password is prompted (twice)
or generated, never taken from flags.

| Flag                | Default | Meaning                                         |
|---------------------|---------|-------------------------------------------------|
| `--kind string`     | `site`  | entry kind: `site`, `card`, `note` or `other`   |
| `--username string` |         | user name or login (visible in the process list) |
| `--url string`      |         | address of the resource (visible in the process list; put URLs with tokens in notes) |
| `--notes string`    |         | free-form notes (visible in the process list; use `--notes-stdin` for secrets) |
| `--notes-stdin`     | off     | read the notes from the next stdin line with `--password-stdin`, otherwise from a hidden prompt; not with `--notes` |
| `--expires string`  |         | expiry date, `YYYY-MM-DD`                       |
| `--generate`        | off     | generate a random entry password instead of prompting |
| `--length int`      | `20`    | password length (requires `--generate`)         |
| `--no-symbols`      | off     | leave out symbol characters (requires `--generate`) |
| `--no-ambiguous`    | off     | leave out look-alike characters `O0o1lI` (requires `--generate`) |

```console
$ printf '%s\n%s\n' correct-horse-demo example-entry-pw | save_pwd add github --username alice --url https://github.com --expires 2027-01-31 --password-stdin
Added "github"
$ printf '%s\n' correct-horse-demo | save_pwd add bank --generate --length 24 --kind card --password-stdin
Added "bank"
(generated password; view it with: save_pwd get bank --show)
```

A generated password is never printed by `add`; use the hint to view it. Adding
a name that already exists (in any case) fails with
`save_pwd: entry "Bank" already exists`.

The entry password, username, URL and notes must be valid UTF-8, whether they
come from a flag, a stdin line or a prompt. Anything else is a usage error
(exit 2) and nothing is saved, for example
`save_pwd: password must be valid UTF-8: invalid input`; the value itself is
never printed. A bad `--username`, `--url` or `--notes` is rejected before any
prompt. NUL bytes are allowed and stored exactly. The same rules apply to
`update`.

### get

`save_pwd get <name> [flags]`: print an entry, with the password masked.
Timestamps are RFC 3339 in UTC.

| Flag             | Meaning                           |
|------------------|-----------------------------------|
| `--show`         | print the password in clear text  |
| `--field string` | print only this field's value and a newline: `password`, `username`, `url`, `notes`, `kind`, `name`, `created`, `updated` or `expires` |
| `--json`         | print the entry as one JSON object on one line, with the password masked unless `--show` |
| `--copy`         | copy the password to the clipboard and clear it after `--clear-after` |
| `--clear-after duration` | how long `--copy` keeps the password on the clipboard, as a Go duration such as `45s` or `2m`: above 0 and at most `10m` (default `30s`; requires `--copy`) |

With `--field`, `created` and `updated` are RFC 3339 in UTC, `expires` is
`YYYY-MM-DD` (or empty), `name` is the name as stored, and `notes` are printed
raw, even across lines. An empty value prints just the newline.
`--field password` prints the password in clear text without `--show`; no other
field reveals it. An unknown field is a usage error (exit 2) that lists the
valid names, and so is `--show` with `--field`, or `--field` with `--json`.

With `--json` (see [Machine-readable output](#machine-readable-output)):

```console
$ printf '%s\n' correct-horse-demo | save_pwd get github --json --password-stdin
{"name":"github","kind":"site","username":"alice","password":"********","url":"https://github.com","notes":"","created":"2026-11-20T20:34:28Z","updated":"2026-11-20T20:34:28Z","expires":"2027-01-31"}
```

```console
$ printf '%s\n' correct-horse-demo | save_pwd get github --password-stdin
Name:     github
Kind:     site
Username: alice
Password: ********
URL:      https://github.com
Notes:    
Created:  2026-11-20T20:34:28Z
Updated:  2026-11-20T20:34:28Z
Expires:  2027-01-31
```

With `--show`, the `Password:` line holds the real password
(here `example-entry-pw`).

With `--copy`, the password goes to the clipboard instead of the screen:

```console
$ save_pwd get github --copy
Master password:
Name:     github
Kind:     site
Username: alice
Password: ********
URL:      https://github.com
Notes:    
Created:  2026-11-20T20:34:28Z
Updated:  2026-11-20T20:34:28Z
Expires:  2027-01-31
Password copied to the clipboard; it will be cleared in 30s (Ctrl+C clears it now)
Clipboard cleared.
```

- The vault is unlocked and the entry found first, so a wrong master password,
  a missing vault or an unknown name never touches the clipboard. The master
  password is wiped before the password is copied.
- stdout gets the usual masked block; the notice and `Clipboard cleared.` go
  to stderr. The password itself is never printed.
- The command stays in the foreground for `--clear-after` (one notice, no
  ticker), then reads the clipboard back. If it still holds the password
  (one trailing newline is ignored), save_pwd clears it and prints
  `Clipboard cleared.`. If you copied something else in the meantime, it is
  left alone and save_pwd prints
  `The clipboard changed since the copy, so it was not cleared.`. If the
  clipboard cannot be read back, it is cleared anyway, after a
  `save_pwd: warning: could not read the clipboard back (...); clearing it anyway`
  line.
- Ctrl+C, SIGTERM or SIGHUP during the countdown clears the clipboard at once
  (with the same rule), prints `save_pwd: interrupted` and exits 130, 143 or
  129. A second signal ends the process without clearing.
- A failure to copy exits 1 with `save_pwd: copy to clipboard: <reason>`,
  before anything is printed. A failure to clear exits 1 with
  `save_pwd: could not clear clipboard: <reason>`, even after Ctrl+C, because
  the password is still on the clipboard.
- A password containing a NUL byte is refused with exit 1, because the
  clipboard would not hold it exactly; use `--field password` or `--show` for
  it. Such a password can only come from a `--password-stdin` line (the hidden
  prompt drops control bytes). Entry passwords are always valid UTF-8, since
  anything else is rejected when it is entered.
- `--copy` with `--field`, `--json` or `--show`, `--clear-after` without
  `--copy`, and a `--clear-after` of 0 or less or over `10m` are usage errors
  (exit 2), so the clear can never be turned off.
- Windows uses the Win32 clipboard and marks the copy as excluded from
  clipboard history (Win+V), cloud clipboard sync and clipboard monitors.
  macOS runs `pbcopy` and `pbpaste`. Linux and the BSDs run `wl-copy` and
  `wl-paste` when `WAYLAND_DISPLAY` is set, otherwise `xclip` or `xsel` when
  `DISPLAY` is set; with neither variable set, or no tool installed, the copy
  fails with exit 1.

### list

`save_pwd list [query] [flags]`: list entries as a table sorted by name.
Passwords are never shown; dates are `YYYY-MM-DD`. With a query, only entries
whose name, username or URL contains it, ignoring case, are listed; notes are
never searched.

| Flag            | Meaning                                                   |
|-----------------|-----------------------------------------------------------|
| `--kind string` | only list entries of this kind: `site`, `card`, `note` or `other` |
| `--json`        | print the entries as one JSON array on one line (`[]` when none), without passwords or notes |

```console
$ printf '%s\n' correct-horse-demo | save_pwd list --password-stdin
NAME    KIND  USERNAME  UPDATED     EXPIRES
bank    card            2026-11-20
github  site  alice     2026-11-20  2027-01-31
$ printf '%s\n' correct-horse-demo | save_pwd list --kind note --password-stdin
No entries.
$ printf '%s\n' correct-horse-demo | save_pwd list --kind card --json --password-stdin
[{"name":"bank","kind":"card","username":"","url":"","created":"2026-11-20T20:35:02Z","updated":"2026-11-20T20:35:02Z","expires":""}]
```

`No entries.` goes to stderr (exit 0), so a pipe reading stdout sees nothing.
With `--json`, no matches print `[]` on stdout and no notice.

When `get`, `update`, `delete` or `rename` find no entry by the name given,
the error names up to three similar ones:
`save_pwd: entry "githb" not found; did you mean "github"?`

### update

`save_pwd update <name> [flags]`: change an entry. Only the flags you give are
changed; an explicitly empty value (for example `--notes ""`) clears that
field.

| Flag                | Default | Meaning                                         |
|---------------------|---------|-------------------------------------------------|
| `--kind string`     |         | new entry kind: `site`, `card`, `note` or `other` |
| `--username string` |         | new user name; empty clears it (visible in the process list) |
| `--url string`      |         | new address; empty clears it (visible in the process list; put URLs with tokens in notes) |
| `--notes string`    |         | new notes; empty clears them (visible in the process list; use `--notes-stdin` for secrets) |
| `--notes-stdin`     | off     | read the notes from the next stdin line with `--password-stdin`, otherwise from a hidden prompt; an empty line clears them; not with `--notes` |
| `--expires string`  |         | new expiry date, `YYYY-MM-DD`; empty clears it  |
| `--change-password` | off     | prompt for a new entry password                 |
| `--generate`        | off     | generate a random entry password instead of prompting |
| `--length int`      | `20`    | password length (requires `--generate`)         |
| `--no-symbols`      | off     | leave out symbol characters (requires `--generate`) |
| `--no-ambiguous`    | off     | leave out look-alike characters `O0o1lI` (requires `--generate`) |

`--change-password` and `--generate` are mutually exclusive. save_pwd unlocks
the vault and finds the entry first, so a wrong master password, a missing vault
or an unknown name fails before you are asked for (or it generates) the new
password.

```console
$ printf '%s\n' correct-horse-demo | save_pwd update github --username bob --password-stdin
Updated "github"
$ printf '%s\n%s\n' correct-horse-demo new-entry-pw | save_pwd update github --change-password --password-stdin
Updated "github"
$ printf '%s\n' correct-horse-demo | save_pwd update github --generate --password-stdin
Updated "github"
(generated password; view it with: save_pwd get github --show)
$ printf '%s\n' correct-horse-demo | save_pwd update github --password-stdin
save_pwd: no changes requested; give a field flag, --change-password or --generate
Run 'save_pwd --help' for usage.
```

### delete

`save_pwd delete <name> [flags]`: delete an entry after a `y/N` confirmation.
The vault is unlocked and the entry found before the question is asked.

| Flag    | Meaning                                  |
|---------|------------------------------------------|
| `--yes` | delete without asking for confirmation   |

```console
$ printf '%s\ny\n' correct-horse-demo | save_pwd delete bank --password-stdin
Delete entry "bank"? [y/N] Deleted "bank"
$ printf '%s\n' correct-horse-demo | save_pwd delete github --yes --password-stdin
Deleted "github"
```

The question is written to stderr. Only `y` or `yes` (any case) confirms;
anything else, including no answer, fails with `save_pwd: deletion aborted`
(exit 1).

### rename

`save_pwd rename <name> <new-name>`: give an entry a new name, keeping its
password, every other field and its creation time; the update time is
stamped. A change of case alone (`github` to `GitHub`) is a rename. Renaming
onto another entry's name fails (exit 1) and saves nothing.

```console
$ printf '%s
' correct-horse-demo | save_pwd rename github "GitHub Work" --password-stdin
Renamed "github" to "GitHub Work"
```

### import

`save_pwd import <file.csv> [flags]`: add the entries of a CSV export from
another password manager. Columns are matched by their header names, in any
order and case, so the exports of Chrome, Edge, Firefox, Safari, Bitwarden,
KeePassXC, 1Password and LastPass work as they are, and so does a
`save_pwd export`.

| Flag                    | Meaning |
|-------------------------|---------|
| `--on-duplicate string` | a row whose name another entry has: `rename` (default; add it as `name (2)`), `skip`, or `fail` (import nothing) |
| `--dry-run`             | print what would be imported and save nothing |

- The file is read and checked before the master password is asked for.
  Every row must be valid, or nothing is saved (exit 2, naming the row).
- A row identical to a stored entry (same kind, username, password, URL,
  notes and expiry), including one an earlier import renamed, is not added
  again, so importing the same file twice adds nothing.
- Rows without a password (secure notes, for example) are skipped and
  listed; columns no field takes (folder, group, custom fields) are ignored
  and listed. A row with no name takes its URL's host. One-time-password
  secrets (`totp` columns) are appended to the notes as `TOTP: ...`, since
  entries have no field for them yet.
- All entries are saved at once, with the same
  [concurrent-change rule](#security-model) as other commands.

```console
$ printf '%s
' correct-horse-demo | save_pwd import chrome.csv --password-stdin
Imported 2 entries into /home/me/.config/save_pwd/vault.db.
  "github" added as "github (2)"
save_pwd: warning: chrome.csv holds your passwords in plain text; delete it when you are done
```

### export

`save_pwd export <file.csv>`: write every entry, passwords and notes
included, to a new CSV file with the columns
`name,kind,username,password,url,notes,expires_on`.

- It always asks for the master password, never the unlock agent's key: a
  plain-text copy of everything needs proof that you know it, as `passwd`
  does.
- The file is created only you can read (mode 0600, or on Windows the same
  protected ACL as the vault) before anything is written, and an existing
  file is never overwritten (exit 1).
- The file is plain text. Import it where you need it, then delete it. Open
  it in a password manager, not a spreadsheet: values are written as
  stored, and a spreadsheet may run one starting with `=` as a formula.

### passwd

`save_pwd passwd`: change the master password and re-encrypt the vault. No
command-specific flags and no arguments.

```console
$ printf '%s\n%s\n' correct-horse-demo new-horse-demo-pw | save_pwd passwd --password-stdin
Master password changed for vault at /tmp/demo/vault.db
```

With `--password-stdin`, line 1 is the current master password and line 2 the
new one, which is not confirmed (as with `init`). Interactively, `passwd` asks
for `Master password: `, then `New master password: ` and
`Repeat new master password: `.

`passwd` always asks for the current master password, even when the vault is
unlocked: it never uses the unlock agent's key, so a stolen vault key cannot
lock you out.

The vault is unlocked first, so a wrong current password or a missing vault
fails before the new password is asked for (or line 2 is read). The whole vault
is then saved under the new password in one atomic save, with a new vault key,
a fresh salt and nonces and the current Argon2id parameters. If the command
fails or is interrupted, nothing is saved and the old password still works.

The old vault key no longer opens the vault, so after a successful change
`passwd` tells the unlock agent to forget the vault; run `unlock` again to go
on without prompts. With `--password-stdin` or `--no-agent`, `passwd` leaves
the agent alone: the stale key it may still hold is forgotten the next time a
command tries it.

The new password follows the `init` rules. Under 8 characters it fails with
`save_pwd: master password must be at least 8 characters` (exit 1). With 8-11
characters the change is made and a warning is printed to stderr afterwards:

```console
$ printf '%s\n%s\n' correct-horse-demo demo-pw2 | save_pwd passwd --password-stdin
Master password changed for vault at /tmp/demo/vault.db
save_pwd: warning: a 8-character master password is weak; use at least 12
```

The new password must also differ from the current one. Otherwise `passwd`
fails with `save_pwd: new master password is the same as the current one`
(exit 1) and writes nothing. Two different new passwords at the prompts fail
with `save_pwd: master passwords do not match`.

`passwd` changes only the vault file at the vault path. Older copies of it
(backups, sync-folder versions, snapshots) still open with the old password;
see [Limitations](#limitations).

### unlock

`save_pwd unlock [flags]`: unlock the vault for a while. `unlock` asks for the
master password once and hands the vault key to the unlock agent, a background
save_pwd process that it starts when none is running. Until the vault locks
again, `get`, `list`, `add`, `update` and `delete` run with no master-password
prompt. No arguments.

| Flag              | Default | Meaning                                         |
|-------------------|---------|-------------------------------------------------|
| `--idle duration` | `15m`   | lock again after this long without a command, as a Go duration such as `30m`: above 0 and at most `8h` |
| `--max duration`  | `8h`    | lock again this long after `unlock` at the latest, however often the vault is used: above 0 and at most `24h`, and not below `--idle` |

```console
$ printf '%s\n' correct-horse-demo | save_pwd unlock --password-stdin
Unlocked vault at /tmp/demo/vault.db; it locks after 15m idle or 8h at most.
$ save_pwd list
NAME    KIND  USERNAME  UPDATED     EXPIRES
bank    card            2026-11-20
github  site  alice     2026-11-20  2027-01-31
$ printf '%s\n' correct-horse-demo | save_pwd unlock --idle 30m --max 1h30m --password-stdin
Unlocked vault at /tmp/demo/vault.db; it locks after 30m idle or 1h30m at most.
```

- Interactively, `unlock` asks for `Master password: `. With
  `--password-stdin` it reads the first stdin line; `unlock` is the one
  command where `--password-stdin` still talks to the agent.
- The flags are checked before any prompt or file access. These are usage
  errors (exit 2) and nothing reaches the agent:
  - `save_pwd: --idle must be greater than 0 and at most 8h`
  - `save_pwd: --max must be greater than 0 and at most 24h`
  - `save_pwd: --idle must not be greater than --max`
  - an unparsable value, for example
    `save_pwd: invalid argument "abc" for "--idle" flag: time: invalid duration "abc"`
  - `save_pwd: --no-agent cannot be used with unlock`
- The vault is then opened as `get` opens it: a wrong master password or a
  missing vault fails with the same message (exit 1), and no agent is started
  or told anything. The exposure warning is printed as with other commands.
- A format 1 vault is saved once as format 2, because a vault key cannot open
  format 1. `unlock` says so on stderr before the success line, and the
  upgrade stays in place even if the agent then fails:
  `save_pwd: note: upgraded vault at /tmp/demo/vault.db to format 2; older save_pwd versions cannot open it`
- If the agent cannot be started or reached, or its pipe or socket belongs to
  another user, `unlock` exits 1 with
  `save_pwd: could not start or reach the unlock agent: <reason>`. On Unix
  systems other than Linux, macOS and FreeBSD there is no agent, so `unlock`
  always fails this way.
- Running `unlock` again replaces the key and restarts both timers. Each
  command run with the key restarts the idle timer only.
- Each vault is unlocked on its own, by its absolute path with symlinks
  resolved: `--vault ./vault.db` and `--vault /tmp/demo/vault.db` name the
  same vault, and unlocking one vault never unlocks another.

With the vault unlocked:

- `get`, `list`, `add`, `update` and `delete` ask the agent for the key first.
  When it opens the vault they skip the master-password prompt; output, exit
  codes and warnings are the same as with the prompt. `add` and `update` still
  ask for an entry password when they need one, and `delete` still asks `y/N`
  (from the first stdin line when stdin is not a terminal). Saves made with
  the key skip Argon2id.
- If the key no longer opens the vault (after a `passwd` in another terminal,
  or an older file restored), the command tells the agent to forget it and
  asks for the master password as usual.
- If the vault file is gone, the command fails with
  `save_pwd: no vault at <path>; run "save_pwd init" first` without prompting.
- With no agent running, no key for this vault, or an agent that cannot be
  reached, the command asks for the master password and prints nothing extra.
- `init` and `passwd` never use the key, and no command run with
  `--password-stdin` or `--no-agent` contacts the agent.

### lock

`save_pwd lock`: lock every unlocked vault. The agent wipes every key and
exits. No command-specific flags and no arguments.

```console
$ save_pwd lock
All vaults locked.
```

With no agent running, nothing is unlocked: `lock` prints the same line and
exits 0. If the agent cannot be reached, for example because its pipe or
socket belongs to another user, `lock` exits 1 with
`save_pwd: could not reach the unlock agent: <reason>`.
`save_pwd: --no-agent cannot be used with lock` is a usage error (exit 2).

### generate

`save_pwd generate [flags]`: print a random password. Needs no vault and no
master password.

| Flag             | Default | Meaning                                   |
|------------------|---------|-------------------------------------------|
| `--length int`   | `20`    | password length, 8 to 256                 |
| `--no-symbols`   | off     | leave out symbol characters               |
| `--no-ambiguous` | off     | leave out look-alike characters `O0o1lI`  |

```console
$ save_pwd generate --length 16
<16 random characters>
$ save_pwd generate --length 6
save_pwd: length 6 must be between 8 and 256: invalid input
Run 'save_pwd --help' for usage.
```

Lengths 8 to 11 are accepted with a warning on stderr, for example
`save_pwd: warning: a 10-character password is weak; use at least 12`. The
same rules apply to `--length` on `add` and `update`.

### completion

`save_pwd completion bash|zsh|fish|powershell`: print a shell completion
script. Load it as your shell expects, for example
`source <(save_pwd completion bash)` in `~/.bashrc`, or
`save_pwd completion powershell | Out-String | Invoke-Expression` in your
PowerShell profile. Commands and flags then complete, and while the vault is
[unlocked](#unlock), so do entry names for `get`, `update`, `delete` and
`rename`. Completion never asks for the master password: with the vault
locked, or with `--no-agent`, it offers no names.

## Scripting

With `--password-stdin`, save_pwd reads secrets from stdin, one per line, in
this order:

| Command                                    | Line 1          | Line 2                        | Line 3 |
|--------------------------------------------|-----------------|-------------------------------|--------|
| `init`                                     | master password | (none; not confirmed)         |        |
| `add` (without `--generate`)               | master password | entry password                |        |
| `add --notes-stdin`                        | master password | entry password                | notes  |
| `add --generate`                           | master password | (none)                        |        |
| `add --generate --notes-stdin`             | master password | notes                         |        |
| `update --change-password`                 | master password | new entry password            |        |
| `update --change-password --notes-stdin`   | master password | new entry password            | notes  |
| `update` (other flags)                     | master password | (none)                        |        |
| `update --notes-stdin` (other flags)       | master password | notes                         |        |
| `delete` (without `--yes`)                 | master password | confirmation answer, e.g. `y` |        |
| `passwd`                                   | master password | new master password (not confirmed) |  |
| `get`, `list`, `delete --yes`              | master password | (none)                        |        |
| `unlock`                                   | master password | (none)                        |        |
| `rename`, `import`, `export`              | master password | (none)                        |        |

- `--password-stdin` and `--no-agent` never touch the unlock agent: no key is
  asked for or forgotten, so an unlocked vault changes nothing and line 1 is
  still the master password. The one exception is `unlock --password-stdin`,
  which hands the key to the agent.
- A trailing `\r` is stripped, so CRLF input works.
- An empty or missing secret line is an error:
  `save_pwd: no password provided on stdin`.
- An entry password or notes line that is not valid UTF-8 is a usage error
  (exit 2): nothing is saved and no later line is read after a rejected
  password. NUL bytes are kept.
- The notes line is one line and is read last, after every secret the command
  already reads, so adding `--notes-stdin` never moves the other lines. An
  empty or missing notes line means empty notes: `add` stores none and `update`
  clears them, like `--notes ""`. `--notes` and `--notes-stdin` together are a
  usage error (exit 2).
- Prompts and notices go to stderr, so stdout carries only results.
- Without `--password-stdin`, secrets are read from a hidden terminal prompt.
  If stdin is not a terminal the command fails with
  `save_pwd: no terminal available; use --password-stdin`. (For `delete`
  without `--password-stdin`, the confirmation answer is read from stdin.)
  The same holds for `--notes-stdin`, which then asks once at a hidden
  `Notes: ` prompt after the passwords, with no confirmation. With the vault
  unlocked, no master password is read at all, and the command fails this way
  only if it still needs another secret.

Example:

```sh
export SAVE_PWD_VAULT=/tmp/demo/vault.db
printf '%s\n' "$MASTER" | save_pwd init --password-stdin
printf '%s\n%s\n' "$MASTER" "$ENTRY_PW" | save_pwd add github --username alice --password-stdin
printf '%s\n%s\n%s\n' "$MASTER" "$CARD_PW" "$PIN" | save_pwd add bank --kind card --password-stdin --notes-stdin
printf '%s\n' "$MASTER" | save_pwd list --password-stdin
```

Keep real secrets out of shell history: load `$MASTER`, `$ENTRY_PW` and `$PIN`
from a protected file or a secret manager rather than typing them literally.

Flag values are not secret. `--username`, `--url` and `--notes` end up in your
shell history and are visible to other local users while the command runs: in
`ps` output on Unix and in the process command line on Windows (Task Manager,
`Get-CimInstance Win32_Process`). Put PINs, recovery codes and other secret
notes in through `--notes-stdin`, and store a URL that carries a token or key as
notes rather than with `--url`.

### Reading one value

`get --field` prints one bare value with no label, so a script needs no
parsing:

```console
$ printf '%s\n' correct-horse-demo | save_pwd get github --field username --password-stdin
alice
```

`--field password` prints the entry password itself, in clear text, to stdout.
A missing entry or a wrong master password leaves stdout empty and exits 1.

### Machine-readable output

`get --json` and `list --json` print compact JSON, one line ending in a
newline, for `jq` and other tools:

- `get <name> --json` prints one object with the keys `name`, `kind`,
  `username`, `password`, `url`, `notes`, `created`, `updated` and `expires`,
  in that order. Every key is always present and every value is a string.
- `list --json` prints an array sorted by name, like the table. Each element
  has `name`, `kind`, `username`, `url`, `created`, `updated` and `expires`.
  It never contains passwords or notes (notes can be secret, see
  `--notes-stdin`). `--kind` still filters. No matches print `[]` (exit 0),
  with no `No entries.` notice.
- `created` and `updated` are RFC 3339 in UTC; `expires` is `YYYY-MM-DD`, or
  `""` when unset.
- The password is `"********"` unless you add `--show`. For the bare password,
  use `--field password`.
- `<`, `>` and `&` are not escaped; newlines in notes are escaped as `\n`, so
  the output stays on one line.
- Warnings (such as an exposed vault file) go to stderr, so stdout always
  parses. A missing entry or a wrong master password leaves stdout empty and
  exits 1.

```sh
printf '%s\n' "$MASTER" | save_pwd list --json --password-stdin | jq -r '.[].name'
```

## Exit codes and errors

| Code | Meaning |
|------|---------|
| `0`  | success |
| `1`  | runtime failure: wrong master password, missing vault, entry not found or already exists, aborted delete, vault changed since it was unlocked, a rejected new master password (too short, the same as the current one, or not confirmed), clipboard copy or clear failed (or the password cannot be copied safely), the unlock agent could not be started or reached (`unlock`, `lock`), I/O error |
| `2`  | usage error: unknown command or flag, wrong number of arguments, invalid name, kind, date, length, `--clear-after`, `--idle` or `--max`, an entry password, username, URL or notes that is not valid UTF-8 (from a flag, stdin or a prompt), `--no-agent` with `unlock` or `lock`, conflicting or missing flags |
| `129` | interrupted by SIGHUP (the terminal was closed; not on Windows); nothing was saved. During the `get --copy` countdown the clipboard is cleared first |
| `130` | interrupted: Ctrl+C at a prompt or while the command ran; nothing was saved. During the `get --copy` countdown the clipboard is cleared first |
| `143` | interrupted by SIGTERM (on Windows also console close, logoff or shutdown); nothing was saved. During the `get --copy` countdown the clipboard is cleared first |

Errors are printed to stderr as `save_pwd: <message>`; usage errors add
`Run 'save_pwd --help' for usage.` Common messages:

```text
save_pwd: cannot unlock vault: wrong master password or corrupted file
save_pwd: no vault at /tmp/demo/vault.db; run "save_pwd init" first
save_pwd: entry "nope" not found
save_pwd: vault changed since it was unlocked; nothing was saved; run the command again
save_pwd: copy to clipboard: no clipboard tool found; install wl-clipboard, xclip or xsel
save_pwd: could not clear clipboard: <reason>
save_pwd: could not start or reach the unlock agent: <reason>
save_pwd: could not reach the unlock agent: <reason>
save_pwd: interrupted
```

The unlock message is the same for a wrong password and a damaged or tampered
file, by design.

The "vault changed" message (exit 1) means another save_pwd process changed
the same entry after this command unlocked the vault, for example an `update`
of `github` in a second terminal while this one waited for a password to
delete it, or kept saving through three tries. Nothing was saved, so the other
change is kept; look at the entry and run the command again if you still want
yours. A change to a different entry is not a conflict: it is kept and yours
is saved on top of it.
`save_pwd: interrupted` means you pressed Ctrl+C (exit 130), or the process
received SIGTERM (exit 143) or SIGHUP (exit 129); nothing was saved. During
the `get --copy` countdown, `Clipboard cleared.` comes first: the clipboard was
cleared before the exit. If that clear fails, the exit code is 1 with
`save_pwd: could not clear clipboard: <reason>` instead, because the password
is still on the clipboard.

## Limitations

These are accepted trade-offs, documented in
[ADR-0002](docs/adr/0002-vault-file-format-and-crypto.md) and
[ADR-0005](docs/adr/0005-vault-key-and-unlock-agent.md):

- Decrypted entry fields and entry passwords (`domain.Password`) are immutable
  Go strings. They cannot be wiped and may linger in the heap, and from there
  in swap or crash dumps, until the memory is reused.
- `encoding/json` intermediate copies, the `bufio` buffer holding
  `--password-stdin` lines, `math/big` values used during generation and library
  internals (Argon2 working memory, the AEAD key schedule) are not cleared.
- No `mlock` or swap protection.
- `get --show`, `get --field password` and `get --json --show` print the
  secret to stdout by design.
- Values given as flags (`--username`, `--url`, `--notes`) are visible in shell
  history, in `ps` output and in the Windows process command line. Only notes
  have a way around it (`--notes-stdin`); a URL with tokens belongs in notes.
  Notes read with `--notes-stdin` are wiped as bytes but then kept as a Go
  string like every other entry field.
- Entry passwords, usernames, URLs and notes must be valid UTF-8 (exit 2
  otherwise), because the vault stores them as JSON text. Versions before this
  rule saved invalid bytes as U+FFFD without a warning; such entries
  still open and keep the U+FFFD, and save_pwd cannot restore the original
  bytes. On Windows, a flag value with an unpaired UTF-16 surrogate reaches
  save_pwd already turned into U+FFFD by the Go runtime, so it cannot be
  detected and is stored as U+FFFD.
- `passwd` re-encrypts only the vault file at the vault path. Older copies of
  it (backups, sync-folder versions, snapshots, a copy on another machine)
  still open with the old master password, and `passwd` does not touch them.
  If the old password leaked, delete or re-create those copies too.
- No key-file unlock (the header reserves a field for it).
- Older save_pwd binaries cannot open a format 2 vault; they report the usual
  unlock error. Every vault this version creates is format 2, a format 1
  vault becomes format 2 on its first save or `unlock`, and there is no
  downgrade.
- While a vault is unlocked, a process running as you can still get the
  vault key, as with ssh-agent: the agent hands keys only to clients that run
  its own executable file, but such a process can run `save_pwd get` itself,
  or start save_pwd and hand it a connection. The check only stops programs
  that connect to the agent and read a key directly. `lock`, `--idle` and
  `--max` bound the window. On FreeBSD the agent cannot tell which program a
  client runs and hands keys to any process of yours.
- The agent hands keys only to the save_pwd executable file it was started
  from. Another save_pwd build (a copy elsewhere, or `go run`) cannot read
  them and asks for the master password instead; `lock`, which any of your
  processes may send, then `unlock` with that build switches over. Upgrading
  save_pwd in place keeps working. On Linux, a client that is not dumpable
  (for example one run setuid) cannot be identified and gets no key.
- The vault key in the agent's memory can reach the page file, swap or the
  hibernation file. There is no `mlock` or `VirtualLock`.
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
  agent's socket lives in the `save_pwd` folder of the user config directory,
  which also holds the default vault. That folder must be yours alone (mode
  `0700`); if it is not, `unlock` fails until you `chmod 700` it.
- The agent indexes vaults by path without folding case, so on Windows two
  spellings of one path (`C:\Vault\v.db` and `c:\vault\v.db`) are two vaults
  to it: unlocking one spelling does not help the other, which asks for the
  master password.
- On Unix, two agents started at the same instant while a crashed agent's
  socket is still there can both remove it; the agent whose new socket was
  removed is unreachable and exits after 10 s (or when a key it was already
  given expires). Run `unlock` again if a command still prompts.
- `lock` locks every vault at once; there is no way to lock one vault alone
  or to list what the agent holds.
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
- Vaults written with more than 256 MiB of Argon2 memory do not open (save_pwd
  never writes such vaults).
- Concurrent changes are detected and merged, not prevented: there is no
  file lock. Only the one entry a command changes is compared, so a concurrent
  change to another field of the same entry is still a conflict, never merged.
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
  item back after save_pwd clears the clipboard. Only Windows clipboard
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

## Development

```sh
go test ./...
go vet ./...
golangci-lint run
govulncheck ./...
```

- Fuzz targets cover the inputs save_pwd trusts least: the vault file
  (`FuzzOpen`, `FuzzTamperedFileIsRefused`, `FuzzDecodeVault` in
  `internal/adapters/encfile`), the agent protocol (`FuzzReadFrame`,
  `FuzzDecodeRequest`, `FuzzDecodeAnswer` in `internal/adapters/agent`), the
  raw-mode secret prompt and the shell quoting of the `view it with` hint
  (`FuzzReadSecretLine`, `FuzzShellQuote` in `internal/adapters/cli`). Their
  seeds run with `go test ./...`; explore with, for example,
  `go test -run '^$' -fuzz '^FuzzOpen$' -fuzztime 1m ./internal/adapters/encfile`.
  Commit any input it finds (under the package's `testdata/fuzz/`) with the
  fix, as a regression seed.
- CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the tests on
  Linux and macOS (with `-race`), Windows and FreeBSD, type-checks OpenBSD,
  NetBSD and other architectures, lints for Linux, Windows and macOS, runs
  govulncheck, and fuzzes each target for 30 s per push (10 min nightly).
- Lint uses golangci-lint v2 with [.golangci.yml](.golangci.yml): errcheck,
  govet, ineffassign, staticcheck and unused, with gofmt as the formatter.
- If `govulncheck ./...` cannot load packages after a toolchain bump, use the
  binary-mode fallback from
  [ADR-0003: toolchain and security checks](docs/adr/0003-toolchain-and-security-checks.md):
  `go build -o save_pwd.exe ./cmd/save_pwd` then
  `govulncheck -mode=binary save_pwd.exe`. Do not commit the binary.
- Contributors need golangci-lint v2 and govulncheck built with go1.27.4 or
  later on `PATH`.

### Architecture

The code follows a hexagonal layout
([ADR-0001](docs/adr/0001-hexagonal-layout.md)):

| Package                     | Role |
|-----------------------------|------|
| `internal/domain`           | core: entries, names, kinds, dates, passwords |
| `internal/app`              | core: use cases, the `Credential` and `VaultKey` types, and the `VaultStore` and `Clock` ports |
| `internal/passgen`          | core: password generation from an injected randomness source |
| `internal/adapters/cli`     | driving adapter: the cobra command tree and exit codes |
| `internal/adapters/encfile` | driven adapter: the encrypted vault file (implements `app.VaultStore`) |
| `internal/adapters/clipboard` | driven adapter: the system clipboard for `get --copy` (implements `cli.Clipboard`): Win32 on Windows, clipboard tools elsewhere |
| `internal/adapters/agent`   | driven adapter: the unlock agent and its client (implements `cli.Agent`): a named pipe on Windows, a Unix socket on Linux, macOS and FreeBSD, a stub elsewhere |
| `internal/adapters/transfer` | adapter: reads the CSV exports of other password managers for `import` and writes the `export` CSV; bytes and strings only, so every entry still goes through the domain |
| `cmd/save_pwd`              | composition root wiring real resources into the CLI |

`internal/architecture_test.go` enforces the import rules: it fails if a core
package imports an adapter, a third-party module, `os`, `net`, `math/rand` or
`unsafe`. Terms are defined in [CONTEXT.md](CONTEXT.md).

## License

There is no license yet.
