# ADR-0007: CSV import and export

Status: accepted

## Context
Nobody moves to a password manager that cannot take their existing passwords, and nobody should stay in one they cannot leave. Every mainstream manager exports CSV, with different column names.

## Decision
- One importer, `internal/adapters/transfer`, matches columns by header name (case-insensitive) against aliases from Chrome, Edge, Firefox, Safari, Bitwarden, KeePassXC, 1Password, LastPass and nook's own export. Why one header-driven reader: per-product parsers would duplicate everything but the names. The package handles only bytes and strings; the CLI builds entries through the domain constructors, so every entry rule applies.
- The file is parsed before the master password is asked for. All-or-nothing: any invalid row is exit 2 naming the row, and nothing is saved. Rows without a password are skipped and reported, since every entry needs one. TOTP columns are appended to the notes (`TOTP: ...`) and reported, not dropped; `get --field totp` turns them into codes (ADR-0010). Unknown columns are reported.
- Duplicates are a core rule (`Session.PlanImport`): an item identical to the stored entry of its name, or to one under an earlier `name (k)`, is already present, which makes re-importing a file a no-op; other clashes follow `--on-duplicate` (`rename` by default, `skip`, `fail`). `Session.Import` saves once through the replay rule (ADR-0002), with every imported name as a target.
- Export always takes the master password, never the agent's key, like `passwd`: a plain-text copy of the whole vault needs proof of the password, not just a cached key. It writes through `encfile.WritePrivateFile` (wired in main as `Deps.WritePrivate`): O_EXCL, never overwriting, and owner-only (0600, or the vault's protected DACL) before the first byte. The CSV buffer is cleared after writing.
- Values are exported as stored. Prefixing formula-like values (`=`, `+`, `-`, `@`) would protect spreadsheets but corrupt the passwords on import elsewhere, so the docs say to open the file in a password manager, not a spreadsheet.

## Consequences
- The import file is read through `Deps.OpenImport`, so the CLI still does no file I/O of its own.
- `FuzzReadCSV` checks that the reader never panics, that every record has a name and a password, and that anything read survives export and re-import unchanged.
- Formats without a header row, or with secrets in columns this alias table does not know, need an alias added or the file's header renamed.
