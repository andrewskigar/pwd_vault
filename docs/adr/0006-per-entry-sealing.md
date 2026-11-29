# ADR 0006: Per-entry sealing (vault format 3)

Status: proposed. Needs a decision before any code: it is a new file format that older binaries cannot open, with no downgrade.

## Context
- Every command decrypts the whole payload, and `encfile` decodes every password and note into immutable Go strings that cannot be wiped (ADR-0002, "Secret handling"). `list` never shows a password, yet each run leaves all of them in the heap, from where they can reach swap or a crash dump. This is the largest residual exposure the README lists.
- `domain.Password` stays string-backed because the JSON payload produces strings; making it wipeable is pointless while the decoder materialises every secret anyway.
- Entries are identified by name, so there is no `rename`, and two copies of a vault (a sync conflict) cannot be merged: a delete and a rename look alike.

## Proposal
Seal each entry's secrets separately, so a command decrypts only the secrets it uses.

- **Layout.** The format 2 header and wrapped vault key stay. The payload becomes an index of entries whose metadata (id, name, kind, username, URL, times, expiry) is sealed together as today, plus one sealed secret blob per entry holding its password and notes. Notes move with the password because `--notes-stdin` made them secret.
- **Keys.** Each blob is sealed with XChaCha20-Poly1305 under `HKDF-SHA256(vault key, info = "save_pwd entry v3" || entry id)`, with a fresh 24-byte nonce per seal. The associated data is the header's first 62 bytes plus the entry id, so a blob cannot be moved to another entry or another vault. The index's own AEAD tag covers each blob's nonce and length, so blobs cannot be dropped, reordered or rolled back one at a time.
- **Entry ids.** A random 128-bit id per entry, assigned when it is created or first rewritten in format 3. The id, not the name, becomes the identity. That enables a `rename` command and lets a later sync merge tell a rename from a delete.
- **Core.** `domain.Entry` holds a `domain.SecretRef` (id plus sealed bytes) instead of `Password`. A new port method opens one secret into a `[]byte`-backed `domain.Secret`, which callers wipe. `list` opens none, `get` opens one, `update --change-password` seals one, and `passwd` rewraps only the vault key, since the per-entry keys derive from the vault key and stay valid.
- **Migration.** Format 2 opens as today. The first save writes format 3 and prints a note, as the format 1 to format 2 upgrade does (ADR-0005). There is no downgrade, and older binaries report the usual unlock error.

## Also in format 3
Each of these adds payload fields, and an older save_pwd that loads a payload with unknown JSON fields ignores them, then drops them on its next save: silent data loss whenever two versions share a vault (two machines, a sync folder). A header version bump, which older binaries refuse with the usual unlock error, is the only safe way to add them, so they ship with this one bump instead of each needing its own:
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

## Open questions for the decision
1. Should notes be sealed with the password, as proposed, or as a separate blob, so `get` without `--show` opens nothing?
2. Should `get --json` without `--show` open nothing, so that only an explicit reveal or `--copy` decrypts?
3. Upgrade on the first save, or only on an explicit `save_pwd upgrade`?
