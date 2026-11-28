# save_pwd domain context

save_pwd is a command-line password vault. Terms used in code and docs:

- **Vault**: the single encrypted file holding all entries. Located by `--vault`, then `SAVE_PWD_VAULT`, then `os.UserConfigDir()/save_pwd/vault.db`.
- **Master password**: the one secret that unlocks the vault. Read from a hidden prompt or the first stdin line with `--password-stdin`; never from argv or env.
- **Entry**: a named credential (name, kind, username, password, URL, notes, created/updated timestamps, optional expiry date).
- **Name**: entry identity. Case-preserving for display, case-insensitive for uniqueness and lookup (`Name.Key()`).
- **Kind**: one of `site`, `card`, `note`, `other`.
- **Core**: `internal/domain`, `internal/app`, `internal/passgen`. Imports only the standard library (no `os`, `net`, `math/rand`, `unsafe`) and other core packages.
- **Adapters**: `internal/adapters/cli` (cobra, driving), `internal/adapters/encfile` (encrypted file, driven, implements `app.VaultStore`) and `internal/adapters/clipboard` (system clipboard, driven, implements `cli.Clipboard` for `get --copy`). `cmd/save_pwd/main.go` is the composition root.
- **Vault key** (planned, ADR-0005): the random key that encrypts the vault's entries. The master password does not encrypt entries directly; it unlocks the vault key. Replaced whenever the master password changes.
- **Agent** (planned, ADR-0005): a background save_pwd process that holds vault keys in memory after `unlock`, so later commands need no master password until it times out or `lock` runs.
- **Unlocked**: a vault whose vault key the agent currently holds.
- **Clear-if-ours**: the rule `get --copy` applies after its countdown or a signal: the clipboard is cleared only if it still holds the copied password (or cannot be read back), so anything the user copied since is kept.

Architecture, format and toolchain decisions: see `docs/adr/` (security checks: `docs/adr/0003-toolchain-and-security-checks.md`).
