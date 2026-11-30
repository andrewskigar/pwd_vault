# ADR 0008: Argon2id cost tuned at init, never lowered

Status: accepted

## Context
- The vault key is wrapped by Argon2id of the master password, and anyone holding a copy of the vault file can guess offline. The cost of each guess is the only defence there.
- The cost was fixed at 3 passes, 64 MiB and 4 threads (`encfile.DefaultParams`), described as "about a second". On a current desktop it takes about 40 ms: 25 times cheaper per guess than intended. A fixed cost is always wrong for most machines.
- Every save with the master password re-wrapped the key with the saving store's params, the defaults, so a cost raised by hand or by a newer binary would silently drop back on the next `add`.

## Decision
- **Never lower.** A master-password save (`Save`, `Rekey`) wraps with the stronger of the store's params and the loaded file's, field by field (`Store.wrapParams`). A vault-key save already keeps the envelope byte for byte. Raising still happens: a store with stronger params raises the file's.
- **Tune at init.** `main` builds the store with `Calibrate(kdfTarget)` (1 s). `Create` times one derivation at `DefaultParams` and scales up until one should take about the target, never below the defaults (`calibrate`). Memory doubles first, up to the 256 MiB cap that decoding accepts, because memory is what makes GPU and ASIC guessing expensive (RFC 9106 favours memory). Passes take the rest, up to 16. Argon2id time grows about linearly with passes times memory, so one measurement is enough; `init` spends roughly one extra derivation on it.
- `init` prints what it chose on stderr: `save_pwd: note: key derivation: Argon2id with 256 MiB of memory, 16 passes and 4 threads, about 620ms on this machine`. The CLI reads it through the optional `KDFSummary` capability, like `Exposed`, so the port is unchanged.
- Only the production store calibrates. Tests build stores with cheap params and no target, so the suite's speed and every existing header expectation are unchanged.

## Consequences
- On the machine that ran it, `init` raised the cost from 3 passes and 64 MiB (about 38 ms) to 16 passes and 256 MiB (about 620 ms), about 20 times the work per guess. A slower machine gets less, but never less than the defaults.
- Unlocking with the master password takes about a second wherever the vault was created; the unlock agent (ADR-0005) still makes later commands skip it.
- A vault created on a fast machine and opened on a much slower one costs more there, up to the caps (16 passes, 256 MiB). That is the price of a cost that does not drop.
- There is no command to lower the cost. Re-creating the vault (`export`, `init`, `import`) is the way, by design.
