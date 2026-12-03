# ADR-0006: Per-entry sealing

Status: accepted

## Context
- Decrypting the whole payload and decoding every password and note into immutable Go strings would leave every secret in the heap on every run, even for `list`, which shows none; from there they can reach swap or a crash dump. That would be the largest residual exposure SECURITY.md lists.
- Making the password type a byte slice is pointless while a JSON decoder materialises every secret as a string anyway.
- Entries identified only by name cannot be merged across two copies of a vault (a sync conflict): a delete and a rename look alike.

## Decision
- **Notes are a secret of their own**, sealed separately from the password: a plain `get` opens the notes it shows but never the password; only `--show`, `--field password`, `--copy` (without another `--field`), `audit` and `export` open passwords.
- **A command opens exactly what it prints, copies or compares.** `get --json` without `--show` opens the notes, which it prints, and not the password, which it masks. `list` and `list --json` open nothing.
- **Layout.** The header and the wrapped vault key are ADR-0005's. The payload JSON, sealed under the vault key, lists each entry's metadata (id, name, kind, username, URL, times, expiry) and its sealed blobs as base64 (`password`, and `notes` only when present); it holds no plaintext secret. The payload's own AEAD binds the blobs to this vault and file, so blobs cannot be dropped, swapped or rolled back one at a time.
- **Blobs.** `nonce(24) || XChaCha20-Poly1305 ciphertext || tag`, under `HKDF-SHA256(vault key, info = "nook entry secret v1" || entry id)`, with a fresh nonce per seal. The associated data is `"NOOK1" || field byte || entry id`, so a blob opens only as the secret of the entry and field it was sealed for. The header bytes are deliberately not in the associated data: they include the salt, which every master-password save renews, so binding blobs to them would force re-sealing every secret on every such save.
- **Entry ids.** A random 128-bit `domain.EntryID` per entry, given at creation. `rename` and `update` keep it, so a later merge of two copies can tell a rename from a delete.
- **Core.** `domain.Secret` holds plaintext in a buffer its holder wipes; entries hold `domain.Sealed` values. The port has `Seal` and `Open`, `Create` writes an empty vault, and `Session.Reveal` opens one field.
- **`passwd`** keeps ADR-0005's rule and draws a new vault key, so `Rekey` re-seals every secret for it and returns the re-sealed vault. Rewrapping only the vault key would have left a leaked vault key able to open every secret in the rotated file.
- **Import** opens a stored entry's secrets only on a name clash, to compare them with the row (ADR-0007).
- **One format, no migration.** nook had no users, so per-entry sealing is simply part of the one vault format: there is no reader for any other layout, no `upgrade` command and no compatibility code.

## Payload additions
A nook that loads a payload with unknown JSON fields ignores them and drops them on its next save, so after the first release a new field needs a new format version that older binaries refuse. Still to come:
- **Delete tombstones**, for a later merge of two copies of a vault.
- **Password history**: the previous passwords of an entry, sealed like the current one, so a mistaken `update --change-password` can be undone.
- **Custom fields**: named extra secrets per entry (security answers, card PIN, recovery codes), which `import` currently ignores and reports.
- **TOTP secrets as a field of their own**: codes already work from the secret kept in the notes (ADR-0010).

## Consequences
- In-heap secret exposure per command drops from every secret in the vault to the ones it prints, copies or compares, which the CLI wipes afterwards. Strings remain only where an interface demands them: `encoding/json` (`get --json`), the clipboard (`get --copy`), CSV (`export`), argv (`--notes`) and the CSV reader (`import`); SECURITY.md lists them.
- Tampering with or swapping one entry's blob fails that entry alone, and the error says which entry; the payload tag still makes a damaged payload the uniform `ErrUnlock`.
- Unchanged: anyone holding the vault key (the agent while unlocked, or a process running as the user) can still decrypt everything. The offline-guessing cost is still Argon2id on the master password.
- Cost: about 40 bytes more per entry, and one HKDF and one AEAD per opened secret.

## Alternatives considered
- **One sealed payload with a byte-slice password type.** Does not help: the JSON decoder still creates strings for every field.
- **A second, secrets-only key.** Adds key management without reducing exposure, since every command would still need it.
- **One file per entry.** Leaks the entry count and change times on disk, breaks the atomic single-rename save and the version token, and makes sync tools harder to use.
