# save_pwd domain context

save_pwd is a command-line password vault. Terms used in code and docs:

- **Vault**: the single encrypted file holding all entries. Located by `--vault`, then `SAVE_PWD_VAULT`, then `os.UserConfigDir()/save_pwd/vault.db`.
- **Master password**: the one secret that unlocks the vault. Read from a hidden prompt or the first stdin line with `--password-stdin`; never from argv or env.
- **Entry**: a named credential (name, kind, username, password, URL, notes, created/updated timestamps, optional expiry date).
- **Name**: entry identity. Display keeps the spelling typed; uniqueness and lookup use `Name.Key()`, Unicode's canonical caseless match (`domain.Fold`), so case and accent encoding do not matter.
- **Kind**: one of `site`, `card`, `note`, `other`.
- **Core**: `internal/domain`, `internal/app`, `internal/passgen`. Imports only the standard library (no `os`, `net`, `math/rand`, `unsafe`) and other core packages.
- **Adapters**: `internal/adapters/cli` (cobra, driving), `internal/adapters/encfile` (encrypted file, driven, implements `app.VaultStore`) `internal/adapters/transfer` (CSV for import and export, used by the CLI) `internal/adapters/clipboard` (system clipboard, driven, implements `cli.Clipboard` for `get --copy`) and `internal/adapters/agent` (unlock agent and its client, driven, implements `cli.Agent`). `cmd/save_pwd/main.go` is the composition root.
- **Vault key**: the random 32-byte key that encrypts the vault's entries (ADR-0005). The master password does not encrypt entries directly; it unlocks (wraps) the vault key. Replaced whenever the master password changes.
- **Credential**: what opens a vault, either the master password or a vault key, never both (`app.Credential`). Commands use the agent's vault key when the vault is unlocked, otherwise the master password; `init` and `passwd` always use the master password.
- **Secret**: an entry's password or notes in plaintext, as `domain.Secret`: a byte buffer its holder wipes, never a string. Opened only when a command prints or copies it (ADR-0006).
- **Sealed**: an entry secret as stored, `domain.Sealed`: encrypted per entry and per field under a key derived from the vault key and the entry id. Entries hold only sealed secrets.
- **Entry id**: `domain.EntryID`, 16 random bytes given at creation and kept by rename and update; each secret is sealed for its entry's id.
- **Agent**: the unlock agent, a background save_pwd process (the hidden `agent` subcommand) that holds vault keys in memory after `unlock`, so later commands need no master password until a key times out, `lock` runs, or on Windows the session locks or the machine suspends.
- **Unlocked**: a vault whose vault key the agent currently holds.
- **Key cache**: `app.KeyCache`, the core's port for the agent (`Get`, `Forget`). `app.Service.Unlock` holds the policy for using it: the cached key first, a stale key forgotten, else the master password.
- **Replay**: when a save meets another writer's commit (`ErrVaultChanged`), `add`, `update` and `delete` reload and re-apply their change if the one entry they target is unchanged; a changed target is a conflict and nothing is saved.
- **Import / export**: CSV in from other managers (`import`, columns matched by header name, all-or-nothing, re-import adds nothing) and out (`export`, master password only, a new owner-only file); `internal/adapters/transfer` reads and writes the CSV (ADR-0007).
- **Pinning**: the agent hands a key only to a client running its own executable file (compared by file identity); `put`, `forget` and `lock` are open to any process of the user.
- **Clear-if-ours**: the rule `get --copy` applies after its countdown or a signal: the clipboard is cleared only if it still holds the copied password (or cannot be read back), so anything the user copied since is kept.

Architecture, format and toolchain decisions: see `docs/adr/` (security checks: `docs/adr/0003-toolchain-and-security-checks.md`).
