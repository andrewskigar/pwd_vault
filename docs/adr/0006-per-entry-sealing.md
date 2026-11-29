# ADR 0006: Per-entry sealing (vault format 3)

Status: accepted (2026-11-29), not yet built. The open questions were decided as recorded under "Decisions".

## Decisions (2026-11-29)
1. **Notes are a blob of their own**, separate from the password. A plain `get` opens the notes it shows but never the password; only `--show`, `--field password` and `--copy` open it.
2. **A command opens exactly what it prints.** `get --json` without `--show` opens the notes, which it prints, and not the password, which it masks. `list` and `list --json` open nothing.
3. **No migration.** save_pwd has no users yet, so format 3 replaces format 2 outright: `init` writes format 3, the format 2 reader and writer are deleted, and a format 2 file is the uniform unlock error. There is no `upgrade` command and no compatibility code. Format 1 support was already removed.

## Context
- Every command decrypts the whole payload, and `encfile` decodes every password and note into immutable Go strings that cannot be wiped (ADR-0002, "Secret handling"). `list` never shows a password, yet each run leaves all of them in the heap, from where they can reach swap or a crash dump. This is the largest residual exposure SECURITY.md lists.
- `domain.Password` stays string-backed because the JSON payload produces strings; making it wipeable is pointless while the decoder materialises every secret anyway.
- Entries are identified by name, so two copies of a vault (a sync conflict) cannot be merged: a delete and a rename look alike.

## Proposal
Seal each entry's secrets separately, so a command decrypts only the secrets it uses.

- **Layout.** The format 2 header and wrapped vault key stay. The payload becomes an index of entries whose metadata (id, name, kind, username, URL, times, expiry) is sealed together as today, plus two sealed secret blobs per entry, its password and its notes (decision 1). Notes are sealed because `--notes-stdin` made them secret.
- **Keys.** Each blob is sealed with XChaCha20-Poly1305 under `HKDF-SHA256(vault key, info = "save_pwd entry v3" || entry id)`, with a fresh 24-byte nonce per seal. The associated data is the header's first 62 bytes plus the entry id, so a blob cannot be moved to another entry or another vault. The index's own AEAD tag covers each blob's nonce and length, so blobs cannot be dropped, reordered or rolled back one at a time.
- **Entry ids.** A random 128-bit id per entry, assigned when it is created. The id, not the name, becomes the identity, so `rename` keeps it and a later sync merge can tell a rename from a delete.
- **Core.** `domain.Entry` holds a `domain.SecretRef` (id plus sealed bytes) instead of `Password`. A new port method opens one secret into a `[]byte`-backed `domain.Secret`, which callers wipe. `list` opens none, `get` opens one, `update --change-password` seals one, and `passwd` rewraps only the vault key, since the per-entry keys derive from the vault key and stay valid.
- **Migration.** None (decision 3).

## Also in format 3
Each of these adds payload fields. An older save_pwd that loads a payload with unknown JSON fields ignores them and drops them on its next save, so new fields need a format version older binaries refuse. There are no older binaries in use (decision 3), but they still ship with format 3, so the format changes once:
- **Entry ids and delete tombstones**, for `rename` by id and a later merge of two copies of a vault.
- **TOTP secrets** as a sealed field of their own, with `get --totp` printing the current code (RFC 6238, standard library only). Until then, `import` keeps them in the notes (ADR-0007).
- **Password history**: the previous passwords of an entry, sealed like the current one, so a mistaken `update --change-password` can be undone.
- **Custom fields**: named extra secrets per entry (security answers, card PIN, recovery codes), which `import` currently ignores and reports.

## Consequences
- In-heap secret exposure per command drops from every secret in the vault to at most one, which the CLI wipes after printing or copying it. Only the secret sealing and opening path holds plaintext.
- Tampering with or swapping one entry's blob fails that entry alone, and the error says which entry; the index tag still makes a damaged index the uniform `ErrUnlock`.
- Unchanged: anyone holding the vault key (the agent while unlocked, or a process running as the user) can still decrypt everything. The offline-guessing cost is still Argon2id on the master password.
- Cost: about 40 bytes more per entry, one HKDF and one AEAD per opened secret, and the domain, port, encfile, CLI and fuzz targets all change. Expect 6 to 8 tracer-bullet slices.

## Alternatives considered
- **Keep format 2 and make `domain.Password` a byte slice.** This does not help: the JSON decoder still creates strings for every field.
- **A second, secrets-only key.** Adds key management without reducing exposure, since every command would still need it.
- **One file per entry.** Leaks the entry count and change times on disk, breaks the atomic single-rename save and the version token, and makes sync tools harder to use.

