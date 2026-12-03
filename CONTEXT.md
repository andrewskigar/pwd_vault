# nook domain context

nook is a command-line password vault. Terms used in code and docs:

- **Vault**: the single encrypted file holding all entries (one format, version 1: a 134-byte header, then the payload, with each entry's secrets sealed again inside it; ADR-0005, ADR-0006). Located by `--vault`, then `NOOK_VAULT`, then `os.UserConfigDir()/nook/vault.db`.
- **Master password**: the one secret that unlocks the vault. Read from a hidden prompt or the first stdin line with `--password-stdin`; never from argv or env.
- **Key file**: an optional file a vault needs besides the master password (`init --key-file`, header unlock method 2, ADR-0011). Its SHA-256 rides in `app.MasterPassword` (`WithKeyFile`) and is mixed into the wrapping key with HKDF; `--key-file` or `NOOK_KEY_FILE` supply it, and `passwd --new-key-file` / `--no-key-file` change it.
- **Entry**: a named credential: an entry id, name, kind, username, URL, created/updated timestamps, an optional expiry date, and a sealed password and optional sealed notes.
- **Name**: entry identity. Display keeps the spelling typed; uniqueness and lookup use `Name.Key()`, Unicode's canonical caseless match (`domain.Fold`), so case and accent encoding do not matter.
- **Kind**: one of `site`, `card`, `note`, `other`.
- **Core**: `internal/domain`, `internal/app`, `internal/passgen`, `internal/otp`. Imports only the standard library (no `os`, `net`, `math/rand`, `unsafe`), other core packages, and `golang.org/x/text/unicode/norm` and `golang.org/x/text/cases` for name matching (ADR-0001).
- **Adapters**: `internal/adapters/cli` (cobra, driving), `internal/adapters/encfile` (encrypted file, driven, implements `app.VaultStore`), `internal/adapters/transfer` (CSV for import and export, used by the CLI), `internal/adapters/clipboard` (system clipboard, driven, implements `cli.Clipboard` for `get --copy`) and `internal/adapters/agent` (unlock agent and its client, driven, implements `cli.Agent`). `cmd/nook/main.go` is the composition root.
- **Vault key**: the random 32-byte key that encrypts the vault's entries (ADR-0005). The master password does not encrypt entries directly; it unlocks (wraps) the vault key. Replaced whenever the master password changes.
- **Credential**: what opens a vault, either the master password or a vault key, never both (`app.Credential`). Commands use the agent's vault key when the vault is unlocked, otherwise the master password; `init`, `passwd` and `export` always use the master password.
- **Secret**: an entry's password or notes in plaintext, as `domain.Secret`: a byte buffer its holder wipes, never a string. Opened only when a command prints or copies it (ADR-0006).
- **Sealed**: an entry secret as stored, `domain.Sealed`: encrypted per entry and per field under a key derived from the vault key and the entry id. Entries hold only sealed secrets.
- **Entry id**: `domain.EntryID`, 16 random bytes given at creation and kept by rename and update; each secret is sealed for its entry's id.
- **Agent**: the unlock agent, a background nook process (the hidden `agent` subcommand) that holds vault keys in memory after `unlock`, so later commands need no master password until a key times out, `lock` runs, or on Windows the session locks or the machine suspends.
- **Unlocked**: a vault whose vault key the agent currently holds.
- **Key cache**: `app.KeyCache`, the core's port for the agent (`Get`, `Forget`). `app.Service.Unlock` holds the policy for using it: the cached key first, a stale key forgotten, else the master password.
- **Replay**: when a save meets another writer's commit (`ErrVaultChanged`), `add`, `update`, `delete`, `rename` and `import` reload and re-apply their change if every entry they target is unchanged (one entry; both names for `rename`; every imported name for `import`), up to three saves; a changed target is a conflict and nothing is saved.
- **Import / export**: CSV in from other managers (`import`, columns matched by header name, all-or-nothing, re-import adds nothing) and out (`export`, master password only, a new owner-only file); `internal/adapters/transfer` reads and writes the CSV (ADR-0007).
- **Audit**: `audit` / `Session.Audit`, an offline check for reused and short (under `app.ShortPasswordBelow`, 12 characters) passwords of `site` and `other` entries, and for expired entries of any kind. It reveals the checked passwords into wiped buffers and prints none.
- **Expired**: an entry whose expiry date is before today (`Entry.ExpiredBy`); the expiry date is the last valid day, and "today" is the local day of the clock (`domain.DateOf`). `get` notes an expired entry on stderr; `list --expiring N` (`ListFilter.ExpiresBy`) lists entries due within N days, expired ones included.
- **TOTP secret**: a one-time password key kept in an entry's notes, as an `otpauth://totp/` URI or a line `TOTP: <URI or base32>`; `get --field totp` turns it into the current code (`internal/otp`, ADR-0010). Nothing new is stored.
- **Terminal view**: the styled, coloured output of `get` and `list` when stdout is a terminal (`Deps.Pretty`, from `cli.StdoutIsPretty`): a card and a table, control characters shown as U+FFFD. Pipes, `--json`, `--field`, `NO_COLOR` and `TERM=dumb` get the plain format, which scripts rely on and which golden files pin.
- **Passphrase**: `generate --words N`, N words from the embedded 2048-word list (`internal/passgen/words.txt`) joined by hyphens, 11 bits per word.
- **Pinning**: the agent hands a key only to a client running its own executable file (compared by file identity); `put`, `forget`, `lock` and `status` are open to any process of the user.
- **KDF cost**: the Argon2id params in the header. `init` tunes them so one derivation takes about a second on its machine (`Store.Calibrate`); master-password saves keep the stronger of the stored and default params, never lower (ADR-0008).
- **Clear-if-ours**: the rule `get --copy` applies after its countdown or a signal: the clipboard is cleared only if it still holds the copied value (or cannot be read back), so anything the user copied since is kept.

Architecture, format and toolchain decisions: see `docs/adr/` (security checks: `docs/adr/0003-toolchain-and-security-checks.md`).
