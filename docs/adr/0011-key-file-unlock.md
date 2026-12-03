# ADR-0011: Key-file unlock

## Status

Accepted. Uses the unlock-method byte ADR-0002 reserved in the header.

## Context

A stolen vault file can be attacked offline with guesses of the master
password; Argon2id makes each guess cost about a second (ADR-0008), but a
weak password still falls. A key file (a file the vault also needs, kept
elsewhere, for example on a USB stick) makes a stolen file useless without
it, however weak the password.

## Decision

- The header's unlock-method byte (offset 10) is `1` for a password alone and
  `2` for a password and a key file. The format version stays 3: a binary
  that predates this ADR rejects method `2` with the uniform unlock error.
- With a key file, the key that wraps the vault key is
  `HKDF-SHA256(ikm = Argon2id(password, salt, params), salt = SHA-256(key
  file), info = "save_pwd vault key wrap with key file v1")`. Both are
  needed; the key file alone is useless without the Argon2id work, and the
  password alone without the file. The payload and per-entry sealing do
  not change: they hang off the vault key.
- Any file of 1 byte to 1 MiB can be a key file; only its SHA-256 is used,
  and the bytes are wiped once hashed. `init --key-file PATH` creates a
  missing file with 32 random bytes, owner-only like the vault; an existing
  file is used as it is.
- The key file comes from `--key-file PATH` or `SAVE_PWD_KEY_FILE`, read with
  every master-password unlock (`app.MasterPassword` carries the digest).
  The unlock agent is unaffected: it holds the vault key, so an unlocked
  vault needs neither the password nor the file.
- Before any Argon2id run, a master password without the key file a vault
  needs gets `this vault needs its key file`, and one with a key file a vault
  does not use gets `this vault does not use a key file`. The method byte is
  authenticated only by the unwrap, so a tampered byte can at most change
  which of these messages a wrong credential gets; it never opens anything.
  A wrong key file is the uniform unlock error, like a wrong password.
- `passwd` keeps the vault's key file by default, switches with
  `--new-key-file PATH` (created if missing, and also the way to add one),
  and drops it with `--no-key-file`. A change of key file alone, with the
  same password, counts as a change.

## Consequences

- Losing the key file loses the vault, exactly like forgetting the master
  password. The README's backup section and the `init` note say so.
- Saves under the vault key keep the envelope, method byte included, so an
  unlocked vault keeps needing its key file.
- Older copies of the vault keep the credentials they were written with
  (see the `passwd` limitation in SECURITY.md).
