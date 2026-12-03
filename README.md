# nook

nook is a command-line password vault. It keeps all your credentials in one
encrypted file, unlocked by a single master password. Each entry has a name, a
kind (`site`, `card`, `note` or `other`), a username, a password, a URL, notes,
created and updated timestamps and an optional expiry date. Names keep the spelling
you type, but names that differ only in case or in how an accent is encoded
are the same entry: `GitHub` and `github`, or `Straße` and `STRASSE`.

Domain vocabulary is defined in [CONTEXT.md](CONTEXT.md).

## Contents

- [Security at a glance](#security-at-a-glance)
- [Install](#install)
- [Vault location](#vault-location)
- [Quick start](#quick-start)
- [Commands](#commands)
- [Backup and recovery](#backup-and-recovery)
- [Development](#development)
- [License](#license)

More documentation:

- [Command reference](docs/commands.md): every command and flag, scripting
  with `--password-stdin` and `--json`, exit codes and error messages.
- [Install and build](docs/install.md) and [development](docs/development.md).
- [SECURITY.md](SECURITY.md): the security model, its limitations, and how
  to report a vulnerability.
- [Architecture decisions](docs/adr/) and the [domain terms](CONTEXT.md).
- [CHANGELOG.md](CHANGELOG.md): what each release changed.

## Security at a glance

- One file, encrypted with XChaCha20-Poly1305 under a random vault key that
  a key derived from your master password with Argon2id wraps. `init` tunes
  its cost so one unlock takes about a second on your machine, and no later
  command lowers it.
  Inside it, every password and note is encrypted again on its own, and a
  command decrypts only what it prints: `list` none, a masked `get` no
  password. `audit` decrypts passwords only to compare them in memory.
  Tampering and a wrong password give the same error.
- The master password and entry passwords are never read from arguments or
  environment variables, only from a hidden prompt or stdin, and secret
  buffers are wiped when done.
- `unlock` hands the vault key to a background agent for a limited time, so
  later commands need no master password; it holds keys only in memory and
  gives them only to its own executable.
- An optional key file (`init --key-file`) makes a stolen vault file useless
  without it, however weak the master password.
- Concurrent changes from two terminals are merged when they touch different
  entries and refused when they touch the same one; nothing is lost silently.
- The vault file is owner-only, and release binaries are reproducible and
  carry signed build provenance.

Read [SECURITY.md](SECURITY.md) for the full model and its limitations
before you rely on it.

## Install

Download the binary for your system from the GitHub releases page (no
version has been tagged yet), and check it before you trust it with your
passwords:

```sh
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify nook_v1.2.3_linux_amd64 --repo andrewskigar/nook
```

Or build it from a clone with Go (the toolchain `go.mod` names downloads by
itself; on Windows the binary is `nook.exe`):

```sh
go install ./cmd/nook
```

Building on Windows, cross-compiling, setting the version and reproducing a
release byte for byte are in [docs/install.md](docs/install.md).

## Vault location

The vault path is chosen in this order:

1. `--vault PATH`
2. the `NOOK_VAULT` environment variable (an empty value counts as unset)
3. the default, `nook/vault.db` inside the user config directory
   (`os.UserConfigDir()`):

| OS      | Default vault path                                              |
|---------|-----------------------------------------------------------------|
| Windows | `%AppData%\nook\vault.db`                                       |
| macOS   | `~/Library/Application Support/nook/vault.db`                   |
| Linux   | `$XDG_CONFIG_HOME/nook/vault.db`, or `~/.config/nook/vault.db` |

`generate` does not use a vault, so it ignores all of these.

## Quick start

Interactively (needs a terminal; prompts go to stderr and input is hidden):

```console
$ nook init
Master password:
Repeat master password:
Created vault at /home/alice/.config/nook/vault.db
$ nook add github --username alice --url https://github.com
Master password:
Entry password:
Repeat entry password:
Added "github"
$ nook get github
Master password:
github  site
────────────────────────────────
Username  alice
Password  ••••••••
URL       https://github.com
...
```

On a terminal `get` shows that card (in colour); piped into another program
it prints plain `Name: github` lines instead. The master password must be at
least 8 characters; 12 or more is recommended, or let
`nook generate --words 6` suggest a passphrase.

To type it once for a series of commands, unlock the vault first:

```console
$ nook unlock
Master password:
Unlocked vault at /home/alice/.config/nook/vault.db; it locks after 15m idle or 8h at most.
$ nook get github
github  site
...
$ nook lock
All vaults locked.
```

## Commands

| Command | What it does |
|---------|--------------|
| [`init`](docs/commands.md#init) | create a new vault |
| [`add`](docs/commands.md#add) | add an entry; its password is prompted or generated |
| [`get`](docs/commands.md#get) | show an entry, print one field, or copy its password or another field to the clipboard |
| [`list`](docs/commands.md#list) | list or search entries, or those expiring soon; passwords are never shown |
| [`audit`](docs/commands.md#audit) | find reused or short passwords and expired entries, offline |
| [`update`](docs/commands.md#update) | change an entry's fields or password |
| [`delete`](docs/commands.md#delete) | delete an entry |
| [`rename`](docs/commands.md#rename) | rename an entry |
| [`import`](docs/commands.md#import) | import a CSV export of another password manager |
| [`export`](docs/commands.md#export) | export everything to a new owner-only CSV file |
| [`passwd`](docs/commands.md#passwd) | change the master password |
| [`unlock`](docs/commands.md#unlock) / [`lock`](docs/commands.md#lock) | keep the vault unlocked for a while, or lock it now |
| [`status`](docs/commands.md#status) | tell whether the vault is unlocked and when it locks |
| [`generate`](docs/commands.md#generate) | print a random password or passphrase |
| [`completion`](docs/commands.md#completion) | print a shell completion script |

On a terminal, `get` and `list` show a styled, coloured view; piped output,
`--json` and `--field` keep the plain format, and `NO_COLOR` turns colour off
([terminal view](docs/commands.md#terminal-view)).

Global flags (`--vault`, `--key-file`, `--password-stdin`, `--no-agent`),
scripting and exit codes are in the [command reference](docs/commands.md).

## Backup and recovery

Everything nook knows is in the one vault file (see
[Vault location](#vault-location)); the unlock agent only holds a key for a
while. If that file is lost or damaged, so are your passwords, so keep copies
of it.

- **Back up** by copying the vault file to another disk, a USB stick or cloud
  storage. A copy stays encrypted and needs no special care beyond that.
  Each save replaces the file with a single rename, so a copy always holds
  one complete version.
- **Check a backup** by opening the copy instead of the live vault. `list`
  only reads, so this changes nothing and proves both the file and your
  master password:

  ```sh
  nook --vault /media/usb/vault.db list
  ```

- **Restore** by copying the backup back to the vault path, or point
  `--vault` or `NOOK_VAULT` at it. A restored file holds what the vault
  held when it was copied: later changes are not in it. If other accounts can
  read the restored file, the next command
  [warns](SECURITY.md#security-model) and the next save makes it owner-only
  again.
- **A copy opens with the master password that was current when it was
  taken.** After `passwd`, older copies still open with the old password. If
  you changed it because it leaked, replace or delete those copies as well
  ([Limitations](SECURITY.md#limitations)).
- **There is no way to recover a forgotten master password**: no reset, no
  hint, no recovery key, and the encryption has no back door. The same goes
  for the key file of a vault made with `--key-file`: back it up too, on
  another medium than the vault. Keep the master
  password somewhere safe outside the vault, such as written down and stored
  where you keep important documents.
- **`export` is not a backup.** It writes every password in plain text. Keep
  backups as copies of the encrypted vault file; if you do export, store the
  CSV encrypted and delete it when you are done.

## Development

Tests, lint, fuzzing, CI and the package layout are in
[docs/development.md](docs/development.md).

## License

nook is released under the [MIT License](LICENSE).
