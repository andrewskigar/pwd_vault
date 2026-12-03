# save_pwd

save_pwd is a command-line password vault. It keeps all your credentials in one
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
- [SECURITY.md](SECURITY.md): the security model, its limitations, and how
  to report a vulnerability.
- [Architecture decisions](docs/adr/) and the [domain terms](CONTEXT.md).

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

Each tagged version gets release binaries for Linux, macOS, Windows and
FreeBSD (amd64 and arm64) on the GitHub releases page, built by the release
workflow ([release.yml](.github/workflows/release.yml)); no version has been
tagged yet. Before you trust a binary with your passwords, check it:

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
anywhere. To build exactly what a release ships, for every platform, from a
clean checkout (in Git Bash or another POSIX shell):

```sh
scripts/build-release.sh v1.0.0 dist
```

It builds with `CGO_ENABLED=0`, `-trimpath` and an empty build id and keeps
debug info, so `govulncheck -mode=binary` can still analyse the files
([ADR-0003](docs/adr/0003-toolchain-and-security-checks.md)).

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

Global flags (`--vault`, `--password-stdin`, `--no-agent`), scripting and exit
codes are in the [command reference](docs/commands.md).

## Backup and recovery

Everything save_pwd knows is in the one vault file (see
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
  save_pwd --vault /media/usb/vault.db list
  ```

- **Restore** by copying the backup back to the vault path, or point
  `--vault` or `SAVE_PWD_VAULT` at it. A restored file holds what the vault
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

```sh
go test ./...
go vet ./...
golangci-lint run
govulncheck ./...
```

- Fuzz targets cover the inputs save_pwd trusts least: the vault file and its
  per-entry secrets (`FuzzOpen`, `FuzzTamperedFileIsRefused`,
  `FuzzDecodeVault`, `FuzzOpenSecret` in `internal/adapters/encfile`), the
  agent protocol (`FuzzReadFrame`, `FuzzDecodeRequest`, `FuzzDecodeAnswer` in
  `internal/adapters/agent`), import files (`FuzzReadCSV` in
  `internal/adapters/transfer`), the raw-mode secret prompt and the shell
  quoting of the `view it with` hint (`FuzzReadSecretLine`, `FuzzShellQuote`
  in `internal/adapters/cli`). Their
  seeds run with `go test ./...`; explore with, for example,
  `go test -run '^$' -fuzz '^FuzzOpen$' -fuzztime 1m ./internal/adapters/encfile`.
  Commit any input it finds (under the package's `testdata/fuzz/`) with the
  fix, as a regression seed.
- CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the tests on
  Linux and macOS (with `-race`), Windows and FreeBSD, type-checks OpenBSD,
  NetBSD and other architectures, lints for Linux, Windows and macOS, runs
  govulncheck, fuzzes each target for 30 s per push (10 min nightly), checks
  every Markdown link and anchor (`go run ./scripts/linkcheck ...`) and checks
  that the agent tooling copies under `.claude`, `.agents` and `.pi` have not
  drifted (`scripts/check-agent-tooling.sh`).
- Tests run in parallel (`t.Parallel`) except those that change process-wide
  state, and timing logic runs in `testing/synctest` bubbles
  ([ADR-0003](docs/adr/0003-toolchain-and-security-checks.md)).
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
| `internal/domain`           | core: entries and their ids, names, kinds, dates, plaintext secrets (`Secret`) and sealed ones (`Sealed`) |
| `internal/app`              | core: use cases (unlock, add, update, rename, delete, import, master-password change, conflict replay), the `Credential` and `VaultKey` types, and the `VaultStore`, `KeyCache` and `Clock` ports |
| `internal/passgen`          | core: password and passphrase generation from an injected randomness source (the 2048-word list is embedded) |
| `internal/otp`              | core: one-time codes (TOTP, RFC 6238) from a parsed key, for `get --field totp` |
| `internal/adapters/cli`     | driving adapter: the cobra command tree and exit codes |
| `internal/adapters/encfile` | driven adapter: the encrypted vault file (implements `app.VaultStore`) |
| `internal/adapters/clipboard` | driven adapter: the system clipboard for `get --copy` (implements `cli.Clipboard`): Win32 on Windows, clipboard tools elsewhere |
| `internal/adapters/agent`   | driven adapter: the unlock agent and its client (implements `cli.Agent`): a named pipe on Windows, a Unix socket on Linux, macOS and FreeBSD, a stub elsewhere |
| `internal/adapters/transfer` | adapter: reads the CSV exports of other password managers for `import` and writes the `export` CSV; bytes and strings only, so every entry still goes through the domain |
| `cmd/save_pwd`              | composition root wiring real resources into the CLI |
| `scripts/`                  | `build-release.sh` (reproducible release builds), `linkcheck` (doc links) and `check-agent-tooling.sh` |

`internal/architecture_test.go` enforces the import rules: it fails if a core
package imports an adapter, `os`, `net`, `math/rand`, `unsafe` or a module
outside the standard library, except `golang.org/x/text/unicode/norm` and
`golang.org/x/text/cases` for matching names
([ADR-0001](docs/adr/0001-hexagonal-layout.md)). Terms are defined in
[CONTEXT.md](CONTEXT.md).

## License

save_pwd is released under the [MIT License](LICENSE).
