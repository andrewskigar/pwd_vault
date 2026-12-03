# ADR-0009: Agent keys in locked memory

## Status

Accepted. Supersedes the "mlock and `VirtualLock` stay out of scope" part of
[ADR-0005](0005-vault-key-and-unlock-agent.md) and
[ADR-0002](0002-vault-file-format-and-crypto.md), for the unlock agent only.

## Context

The unlock agent holds each vault key for up to its maximum lifetime (24 h at
most). It is the longest-lived secret save_pwd keeps, and an idle agent's
pages are good candidates for the OS to write to swap or the page file, where
the key outlives the agent. Every other command holds its secrets for
seconds and wipes them; locking memory for those would cost more than it
saves, and Go strings that hold decrypted values cannot be locked anyway.

## Decision

- The agent's keyring keeps every key in a slot of a `keyArena`. The arena
  allocates whole pages (`os.Getpagesize`) from the Go heap, locks each in
  RAM when it first allocates it (`mlock` on Linux, macOS and FreeBSD,
  `VirtualLock` on Windows), and cuts it into 32-byte slots.
- Pages are never freed or unlocked. A dropped key's slot is zeroed and
  reused, so the arena grows only to the most keys held at once: one page
  holds 128 keys. The Go garbage collector does not move heap objects, so a
  slot stays inside its locked page.
- `put` copies the key it decoded into a new slot, wipes the decoded copy,
  and only then releases the replaced key's slot.
- Locking is best effort. If the OS refuses (a memory-lock limit such as
  `RLIMIT_MEMLOCK`, or the Windows minimum working set), the page is used
  unlocked and the agent works as before. Unlike the crash-dump hardening,
  which fails closed, a refused lock does not stop `unlock`: the agent runs
  detached and could only report it by failing.
- `ServerConfig.LockMemory` replaces the lock function. Locked pages count
  against a per-process quota, and the tests start hundreds of servers in one
  process, so they pass a counting fake; `lockMemory` itself is tested on its
  own, and on Linux against the kernel's `VmLck` count.

## Consequences

- A key the agent holds is not written to swap or the page file on platforms
  that grant the lock, which is all of them at default limits.
- Hibernation still writes all of RAM, locked pages included, to disk; the
  Windows wipe on suspend remains the mitigation there.
- The short-lived buffers around a key (the request frame, the decoded key
  before `put` copies it, the answer to a `get`) are still ordinary heap
  memory, wiped as soon as they are used.
- Commands other than the agent lock nothing.
