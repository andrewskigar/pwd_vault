# Architecture

A guided tour of the code for a new developer: how the packages fit
together, what happens when a command runs, and the rules that explain why
the code is shaped the way it is. For the checks to run and the CI picture,
see [development.md](development.md); for the terms used here,
[CONTEXT.md](../CONTEXT.md).

## The big picture

nook uses a hexagonal layout, also called ports and adapters
([ADR-0001](adr/0001-hexagonal-layout.md)). A pure core holds the business
rules and knows nothing about files, terminals or sockets. Around it,
adapters do the real I/O. One small `main` connects the two.

```text
              ┌────────────────────────── cmd/nook/main.go ───────────────────────────┐
              │   composition root: builds real resources, passes them in as cli.Deps  │
              └───────────────────────────────────┬────────────────────────────────────┘
                                                  ▼
   DRIVING ADAPTER          internal/adapters/cli  (cobra commands, flags, prompts, output, exit codes)
                                                  │ calls use cases
                                                  ▼
   ┌──────────────── CORE (pure: no os, net, unsafe, adapters) ─────────────────────┐
   │  internal/app      use cases: Service, Session, Unlock, import, passwd …       │
   │                    ports: VaultStore, KeyCache, Clock                         │
   │  internal/domain   Entry, Name, Kind, Date, Vault, Secret, Sealed              │
   │  internal/passgen  password / passphrase generation                           │
   │  internal/otp      TOTP codes (RFC 6238)                                       │
   └────────────────────────────────────────────────────────────────────────────────┘
                                                  ▲ the ports are implemented by
   DRIVEN ADAPTERS   encfile (vault file) · agent (key cache) · clipboard · transfer (CSV)
```

**The dependency rule:** arrows only point inward. The core never imports an
adapter, `os`, `net`, `math/rand` or `unsafe`.
[architecture_test.go](../internal/architecture_test.go) fails the build if it
does.

## Top-level folders

| Path | What it is |
|------|------------|
| [cmd/nook/](../cmd/nook/main.go) | `main`: the only place real resources (`os.Stdin`, `crypto/rand`, `time.Now`, the agent, the clipboard) are created |
| `internal/` | all the application code (see below) |
| `docs/` | [commands.md](commands.md) (user-visible behaviour), [development.md](development.md), this file, and `adr/` (one file per design decision) |
| `scripts/` | the reproducible release build, the Markdown link checker, and the check that keeps the agent-tooling copies in sync |
| `site/` | the static landing page, deployed to GitHub Pages |
| `.factory/` | records of past AI Software Factory runs (briefs, specs, reviews); not runtime code |
| `.claude/`, `.agents/`, `.pi/` | three synced copies of the AI tooling |

## What each `internal/` package does

### Core

The core is pure and unit-testable without any I/O.

- **[internal/domain](../internal/domain/vault.go)**: the vocabulary of the
  vault.
  - `Entry` holds an id, name, kind, username, URL, timestamps and expiry,
    plus a password and notes that are stored sealed (encrypted).
  - `Vault` is the set of entries, keyed by name with case ignored.
  - `Secret` is a plaintext byte buffer you wipe after use; `Sealed` is
    ciphertext.
  - Validation lives here: invalid input returns `domain.ErrInvalid`.
- **[internal/app](../internal/app/service.go)**: the use cases.
  - **Ports**, the interfaces the core needs filled in:
    - `VaultStore` loads, saves and rekeys the vault, and seals or opens a
      secret.
    - `KeyCache` gets or forgets a cached vault key.
    - `Clock` gives the current time.
  - **`Service`** is the entry point for one vault: `Init`, `Open`, and
    `Unlock` (try the cached key first, else ask for the master password).
  - **`Session`** is an opened vault: `List`, `Find`, `Add`, `Update`,
    `Delete`, `Rename`, `Reveal`, `ChangeMaster`. Writes go through `commit`,
    which replays the change if another writer saved the file in the
    meantime (see [Writes](#writes-add-update-delete-rename)).
  - Secret wrappers: `MasterPassword`, `VaultKey`, and `Credential` (either a
    master password or a vault key). All of them can be wiped, and all print
    as a mask, never their value.
- **[internal/passgen](../internal/passgen/generator.go)**: random passwords
  and passphrases. The randomness source is passed in, and the word list is
  embedded from `words.txt`.
- **[internal/otp](../internal/otp/otp.go)**: computes TOTP codes from a key.

### Adapters

- **[internal/adapters/cli](../internal/adapters/cli/cli.go)**: the driving
  adapter.
  - [cli.go](../internal/adapters/cli/cli.go) holds `Execute`, the `Deps`
    struct (every port the CLI needs), the root command and its persistent
    flags (`--vault`, `--password-stdin`, `--no-agent`, `--key-file`), and the
    mapping from errors to exit codes.
  - There is one file per command: `init.go`, `add.go`, `get.go`, `list.go`,
    `update.go`, `delete.go`, `rename.go`, `passwd.go`, `unlock.go`,
    `lock.go`, `audit.go`, `transfer.go` (import and export), `generate.go`,
    `completion.go`.
  - [vault.go](../internal/adapters/cli/vault.go) holds `commandEnv`, the
    shared context every command receives: it resolves the vault path and
    runs `unlockVault`.
  - [secrets.go](../internal/adapters/cli/secrets.go) is where the master
    password, entry passwords and notes are read, from a prompt or from
    stdin.
  - [errors.go](../internal/adapters/cli/errors.go) sorts errors into
    `usageError` (exit 2) and `runError` (exit 1), and words user-facing
    failures.
  - Subpackages:
    - `render/` handles all output formatting: the plain block, table, JSON,
      `--field` values, and the styled `Pretty` view.
    - `terminal/` provides the hidden raw-mode password prompt and decides
      whether stdout gets pretty output.
    - `signals/` turns Ctrl+C, SIGTERM and SIGHUP into context cancellation
      and the right exit code.
    - `totp/` finds a TOTP secret in an entry's notes.
- **[internal/adapters/encfile](../internal/adapters/encfile/store.go)**
  implements `app.VaultStore` as one encrypted file.
  - Argon2id derives a key from the master password (plus the key-file
    digest, if one is used).
  - That key wraps a random vault key with XChaCha20-Poly1305.
  - The vault key encrypts the payload, and each secret is sealed per entry
    and per field.
  - Writes are atomic and detect conflicting writers.
  - The format lives in [format.go](../internal/adapters/encfile/format.go)
    and is frozen ([ADR-0002](adr/0002-vault-file-format-and-crypto.md)).
- **[internal/adapters/agent](../internal/adapters/agent/doc.go)**: the
  unlock agent ([ADR-0005](adr/0005-vault-key-and-unlock-agent.md)).
  - The agent is a background nook process that keeps vault keys in locked
    memory. It is reached over a named pipe on Windows and a Unix socket
    elsewhere.
  - The client half implements `cli.Agent`, which includes `app.KeyCache`.
  - Many files are OS-specific (`*_windows.go`, `*_unix.go`, `*_linux.go`…).
- **[internal/adapters/clipboard](../internal/adapters/clipboard/doc.go)**:
  `get --copy`. Uses Win32 on Windows and external clipboard tools elsewhere.
- **[internal/adapters/transfer](../internal/adapters/transfer/csv.go)**:
  reads other password managers' CSV exports and writes nook's export CSV. It
  only parses; every entry still goes through `domain` validation.

## Flow of execution

### Reading: `nook get github --show`

1. **[main.go](../cmd/nook/main.go)**
   - `signals.NotifyTermination` creates a `ctx` that is cancelled on Ctrl+C.
   - `cli.Execute(ctx, os.Args[1:], cli.Deps{...})` receives the real
     resources: the `encfile` store factory, the agent client, the
     clipboard, the terminal prompter, the clock and `crypto/rand`.
2. **[cli.Execute](../internal/adapters/cli/cli.go)**
   - Builds the cobra tree (`newRootCommand`), creates one `commandEnv` for
     the invocation and runs the command.
   - Turns the returned error into an exit code: 0 OK, 1 run failure, 2
     usage error, or the signal code if interrupted. The error is printed as
     `nook: <message>`.
3. **[get.go](../internal/adapters/cli/get.go) `RunE`**, wrapped in
   `action(...)` so its errors are classified:
   - parses the name and checks the flag combination before any prompt or
     file access;
   - decides which secrets to open (`secretsShown`): with `--show` that is
     the password and notes, without it only the notes.
4. **`fetchEntry` → `env.unlockVault`**
   ([vault.go](../internal/adapters/cli/vault.go))
   - Resolves the path: `--vault`, then `NOOK_VAULT`, then the default in the
     user config dir.
   - Calls **`app.Service.Unlock`** ([unlock.go](../internal/app/unlock.go)):
     1. Asks the agent (`KeyCache.Get`) for a cached vault key. If that key
        opens the vault, no prompt is needed.
     2. If the key is stale, the agent is told to `Forget` it and the flow
        falls through.
     3. Otherwise it calls the `MasterSource`, which prompts for the master
        password, and runs `Service.Open`.
   - `Open` calls **`VaultStore.Load`**, which is `encfile`: read the file,
     derive the key, unwrap the vault key, decrypt the payload into a
     `domain.Vault`. The result is an `*app.Session`.
5. **`findEntry` + `sess.Reveal`**
   - Finds the entry. If the name is unknown, the error message suggests
     similar names (`Session.Similar`).
   - Opens only the sealed fields this mode will print.
   - `defer sess.Wipe()` clears the keys and master password before anything
     is printed.
6. **`render`**
   - Writes the entry through `env.view()`: pretty on a terminal, plain in a
     pipe. `--json`, `--field` and `--copy` take their own branches.
   - The revealed secrets are wiped with `defer r.Wipe()`.
7. The command returns `nil`, so `Execute` returns exit code 0.

### Writes: `add`, `update`, `delete`, `rename`

1. Steps 1–4 are the same as for `get`.
2. The command calls a `Session` method, which calls `Session.commit`
   ([session.go](../internal/app/session.go)):
   1. Apply the change to the in-memory vault, then `VaultStore.Save`.
   2. If the file changed on disk since it was loaded (`ErrVaultChanged`),
      reload the vault.
   3. If the entries this change touches are still as they were, replay the
      change and save again. Otherwise give up rather than overwrite another
      writer's edit.

### `nook unlock`

1. Always asks for the master password (`openWithMasterPassword`). A cached
   key is never enough here.
2. Calls `Agent.Put`, which starts the agent if it isn't running, using the
   hidden `agent` subcommand that `main` wires through `ServeAgent`.
3. The agent keeps a copy of the vault key until the idle or maximum timeout.
   Later commands get it in step 4.1 of the `get` flow.
4. `passwd` and `export` also insist on the master password.

## Rules that explain the shape of the code

- **Secrets are byte buffers you wipe, not strings.** A secret becomes a
  string only where an interface forces it (JSON, clipboard, CSV), and each
  such place is listed in [SECURITY.md](../SECURITY.md).
- **Open only what you print**
  ([ADR-0006](adr/0006-per-entry-sealing.md)). This is why `secretsShown`
  exists. `TestCommandsOpenOnlyTheSecretsTheyPrint` pins it, and every new
  command must be added to that test.
- **One uniform unlock error.** A wrong password, a wrong key file, a stale
  key and a tampered file all return `app.ErrUnlock`, so a failure reveals
  nothing to an attacker.
- **Plain output is a contract** for scripts. It is pinned by golden files in
  `internal/adapters/cli/testdata/` and formatted only in `render/`.
- **Everything is injected through `cli.Deps`.** That's why tests can run the
  whole CLI with fake stores, a fake agent, a fake clock and a fake
  clipboard, and no real terminal.

## Adding a new command

1. Create `internal/adapters/cli/<cmd>.go` with `newXCommand(env)`, and
   register it in `newRootCommand`.
2. Put any new business logic in `app.Session` or `app.Service`, not in the
   CLI. If it needs new I/O, add a port and an adapter.
3. Put output in `render/`. Add golden tests, and add the command to
   `TestCommandsOpenOnlyTheSecretsTheyPrint`.
4. Update [commands.md](commands.md) and [CHANGELOG.md](../CHANGELOG.md),
   plus SECURITY.md, CONTEXT.md or an ADR if relevant.
5. Run the checks in [AGENTS.md](../AGENTS.md), including the cross-OS
   `go vet` loop.

## What to read next

[CONTEXT.md](../CONTEXT.md) for the terms, then
[development.md](development.md), ADRs
[0001](adr/0001-hexagonal-layout.md),
[0002](adr/0002-vault-file-format-and-crypto.md),
[0005](adr/0005-vault-key-and-unlock-agent.md) and
[0006](adr/0006-per-entry-sealing.md), and then one command file end to end
([get.go](../internal/adapters/cli/get.go) is a good one).
