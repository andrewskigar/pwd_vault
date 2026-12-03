# Changelog

All notable changes to save_pwd. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [0.1.0] - not yet tagged

The first release.

### Vault and security

- One vault file encrypted with XChaCha20-Poly1305 under a random vault key,
  wrapped by a key derived from the master password with Argon2id, whose
  cost `init` tunes to about a second on your machine and no later command
  lowers ([ADR-0002](docs/adr/0002-vault-file-format-and-crypto.md),
  [ADR-0008](docs/adr/0008-argon2-calibration.md)).
- Every password and note is sealed again on its own, and a command decrypts
  only what it prints ([ADR-0006](docs/adr/0006-per-entry-sealing.md)).
- Optional key file: `init --key-file` makes a stolen vault file useless
  without it ([ADR-0011](docs/adr/0011-key-file-unlock.md)).
- Atomic, durable saves; concurrent changes are merged or refused, never
  lost; the vault file is owner-only.
- `unlock` keeps the vault key in a background agent for a limited time, in
  memory locked in RAM, handed only to save_pwd itself
  ([ADR-0005](docs/adr/0005-vault-key-and-unlock-agent.md),
  [ADR-0009](docs/adr/0009-agent-keys-in-locked-memory.md)); `status` shows
  when it locks, and `lock` (or `lock --vault`) locks it now.

### Commands

- `init`, `add`, `get`, `list`, `update`, `delete`, `rename` and `passwd`.
- `generate`: random passwords, or passphrases with `--words`.
- `get --copy` puts the password, or any `--field`, on the clipboard and
  clears it again ([ADR-0004](docs/adr/0004-clipboard-copy.md)).
- `get --field totp`: one-time codes from TOTP secrets kept in notes
  ([ADR-0010](docs/adr/0010-totp-codes-from-notes.md)).
- `audit`: reused and short passwords and expired entries, offline.
- `list --expiring N` and an expiry note from `get`.
- `import` from other managers' CSV exports and `export` to a new owner-only
  CSV file ([ADR-0007](docs/adr/0007-import-export.md)).
- A styled view of `get` and `list` on a terminal; scripts keep the plain
  format, `--json` and `--field`.
- Shell completion for bash, zsh, fish and PowerShell.

### Releases

- Binaries for Linux, macOS, Windows and FreeBSD on amd64 and arm64, built
  reproducibly (byte-identical from Windows and Linux), with SHA256SUMS,
  signed build provenance and a CycloneDX SBOM
  ([install](docs/install.md)).
