# ADR 0002: Vault file format and cryptography

Status: accepted

## Decision
- One file: a 62-byte versioned binary header (magic, format version, KDF id, Argon2id time/memory/threads, 16-byte salt, AEAD id, 24-byte nonce) followed by an XChaCha20-Poly1305 ciphertext of a JSON payload.
- Key derivation: Argon2id from the master password; parameters live in the header so they can be raised later. Decoding bounds them (time 1-16, memory at most 256 MiB (four times the 64 MiB default), threads 1-16) and files over 64 MiB are rejected. An out-of-bounds header fails with `ErrUnlock` before the KDF runs, so a forged header cannot make Load allocate more than 256 MiB.
- The whole header is the AEAD associated data. Any tampering or wrong password yields the same `ErrUnlock` message.
- Every save uses a fresh random salt and nonce, writes a temp file in the same directory, fsyncs, and renames atomically. New vaults use O_EXCL.
- Owner-only permissions are applied to the reserved vault file and to every temp file before any data is written; rename keeps them, so saving an older vault also upgrades its permissions.
  - Windows: a protected DACL (no inherited ACEs) with exactly two allow ACEs, full control (`FA`) for the current process user and for SYSTEM. Why: the default inherited DACL also grants Administrators, and mode bits mean nothing there. The rights are set by path (`SetNamedSecurityInfo`) because Go opens files without `WRITE_DAC`. Volumes without ACL support (FAT/exFAT, `ERROR_NOT_SUPPORTED`) proceed without an ACL; any other failure aborts the write and removes the temp or reserved file.
  - Elsewhere: an explicit chmod to 0600 for files and 0700 for a created directory, so the umask can neither loosen nor over-tighten them.
  - Directories: only the vault's immediate parent, and only when Create itself created it, gets the owner-only rights (on Windows with object- and container-inherit flags). An existing directory (e.g. Documents) belongs to the user and is left untouched, and intermediate levels created by `MkdirAll` keep their defaults.
- Symlinked vault paths: each save resolves the vault path once (`filepath.EvalSymlinks`), creates the temp file in the target's directory and renames it onto the target, so the link itself survives and the rename stays atomic within one directory. Why: users keep the vault in a synced or dotfiles folder and link to it; replacing the link with a regular file would silently stop syncing, and Load already follows links, so saves should too. If nothing exists at the path, the save writes the path itself.
  - Dangling link: Load reports `ErrVaultNotFound`; Create keeps its O_EXCL reservation, so it reports `ErrVaultExists` and never follows or replaces the link.
  - Limits: the path is resolved once per save, so retargeting the link mid-save is possible only for an attacker with write access to the vault directory, which is outside the threat model. Hardlinks and Windows junctions are not handled specially.
- Secrets never come from argv or env: the master password and entry passwords are read only from a hidden prompt or stdin. Notes are optional on argv (`--notes`, like `--username` and `--url`, whose flag help says they are visible in the process list); `--notes-stdin` keeps them off it by reading the next stdin line after every secret the command already reads, or one hidden `Notes: ` prompt, only after unlock (and, for `update`, after the entry is found). `--notes` with `--notes-stdin` is a usage error. `get` masks by default; `list` never prints passwords.
- Password generation uses `crypto/rand` with unbiased sampling and Fisher-Yates shuffling.

## Secret handling
Secret bytes are wiped (zeroed in place) as soon as the code is done with them. Go cannot guarantee more than that, so the residual exposure is listed here.

What is wiped, and where:
- Master password: it stays `[]byte` from the prompt or stdin line (`secretSource.master`/`newMaster`) through `app.NewMasterPassword`, which takes the buffer without copying, to `argon2.IDKey(mp.Bytes(), ...)`. Every command wipes it with `defer mp.Wipe()`. It is never converted to a string.
- Entry password typed by the user: `newEntryPassword` converts the bytes to `domain.Password` exactly once and clears the buffer on the next line, before validation can return. `promptConfirmed` clears the repeat buffer always and the first buffer on mismatch or error; `lineReader` clears a partial line on a read error.
- Generated password: `passgen.Generate` builds it in a fixed-capacity byte buffer, converts it once and clears the buffer, and also clears it on every randomness error.
- Notes read with `--notes-stdin`: `secretSource.notes` converts the prompt or stdin bytes to the notes string exactly once and clears the buffer on the next line.
- Vault storage: the derived key and the JSON plaintext are cleared after encrypting (`seal`) and after decrypting (`Load`).

Residual limits (accepted):
- `domain.Password` and every JSON-decoded entry field are immutable Go strings. They cannot be wiped and may linger in the heap, and from there in swap or crash dumps, until the GC reuses the memory. The GC may also copy them.
- The notes string made from `--notes-stdin` bytes goes into `app.EntryDraft`/`EntryChanges` and `domain.Entry`; like every entry field it cannot be wiped.
- `encoding/json` makes intermediate copies while encoding and decoding that are not cleared.
- `bufio.Reader`'s internal buffer still holds the stdin lines (`--password-stdin` secrets) it has read.
- `math/big` values for the random indices exist during generation and are not cleared.
- Library internals (Argon2 working memory, the AEAD's key schedule) are not under our control.
- `get --show` prints the secret to stdout by design.

Changing `domain.Password` to a byte type, mlock and swap protection are out of scope; `domain.Password` stays string-backed.

## Shell hint quoting
`add --generate` prints a "view it with" hint containing the entry name, which `domain.NewName` lets contain shell metacharacters. `shellQuote` (`internal/adapters/cli/quote.go`) prints the name bare if it is plain, double-quoted if it has only characters that are literal inside double quotes, and otherwise single-quoted. A leading `-` is guarded with `--`. Inside single quotes, ASCII `'` and the typographic single quotes (U+2018, U+2019, U+201A, U+201B) are written as `'"<char>"'`, not `'\''`: PowerShell parses `'\''` as a close quote plus a bare `\`, which was a real injection there. Typographic double quotes (U+201C, U+201D, U+201E) are quote characters in PowerShell, so they force single quoting.

| Shell | Support |
|---|---|
| POSIX shells (sh, bash, zsh) | All names: the pasted hint is one literal argument |
| PowerShell | All names except single-quoted ones containing `'` or a typographic single quote. PowerShell splits those into several literal arguments, nothing runs, and `get` (exactly one argument) rejects the command |
| cmd.exe | Bare and double-quoted names only |

## Concurrent changes and interruption
Mutating commands load the vault, wait for human input (entry password, y/N), then save. Without a check, two overlapping commands both succeeded and the later rename silently dropped the earlier commit.
- Version token: `encfile.Store` keeps the SHA-256 of the raw file bytes (ciphertext, before decryption) from its last successful `Load`, taken from the same single read it decrypts. `Save` hashes the resolved target (symlink followed, the file the rename replaces) after the temp file is written, synced and closed, immediately before the rename. A mismatch, a missing file or an unreadable or oversize file fails with `app.ErrVaultChanged`; the temp file is removed and the vault is left byte-identical. A successful save updates the token to the bytes it wrote, so a second save by the same store is no conflict. A store that never loaded skips the check. Why a hash of the whole file: every save uses a fresh salt and nonce, so any other commit changes the bytes, and the token needs neither the password nor a KDF run, so the uniform `ErrUnlock` is untouched. No format change and no header field.
- The CLI prints `save_pwd: vault changed since it was unlocked; nothing was saved; run the command again` and exits 1, with no success output.
- Limits (accepted): this is detection, not locking. A writer that commits between the check and the rename can still be overwritten (microseconds instead of however long the user takes to type), and a change restored to the exact loaded bytes is not noticed. OS file locks stay out of scope.
- Hidden prompts put the terminal in raw mode (`term.MakeRaw`, restore deferred) and read byte by byte instead of `term.ReadPassword`. Why: `ReadPassword` keeps ISIG (Unix) or processed input (Windows) on, so Ctrl+C became a signal that the process-wide `signal.NotifyContext` swallowed while the read kept waiting for Enter. In raw mode Ctrl+C arrives as byte 0x03 and `readSecretLine` returns `cli.ErrInterrupted`, wiping the buffer. Enter is `\r` or `\n`, Backspace deletes one byte, Ctrl+D on an empty line is EOF, and other control bytes and ANSI escape sequences (arrow keys) are ignored. Outgrown and deleted bytes are zeroed too.
- Termination signals: `cli.TerminationSignals()` (build-tagged) is `os.Interrupt`, `SIGTERM` and `SIGHUP` outside Windows, and `os.Interrupt` and `SIGTERM` on Windows, where Go reports console close, logoff and shutdown as `SIGTERM` and never delivers `SIGHUP`. `main` wraps its context with `cli.NotifyTermination`, which cancels it with cause `cli.SignalError{Signal}` on the first of them and then releases its handler, so a second signal gets Go's default action and terminates the process during steps that do not check the context (Argon2, the cooked-mode y/N read).
- `cli.ErrInterrupted` and a cancelled context print only `save_pwd: interrupted`. The exit code is 128 + the signal number when the context's cause is a `SignalError` (143 for SIGTERM, 129 for SIGHUP), and 130 (128 + SIGINT) otherwise, including Ctrl+C read as a byte at a hidden prompt. `delete` checks the context after the answer, and `Save` checks it before the rename, so an interrupted command never saves.
- Prompt guard: raw mode does not block SIGTERM or SIGHUP, and cancelling the context cannot unblock the `Read` waiting on stdin, so the deferred restore would never run. While the terminal is raw, the prompter also subscribes to `TerminationSignals()` and runs `watchTermination`, which on a signal restores the terminal, zeroes the secret buffer up to its capacity (a copy grown inside `readSecretLine` is out of reach; the process exits next), writes a newline and `save_pwd: interrupted` to stderr, and ends the process through the `exit` function injected into `NewTerminalPrompter` (`os.Exit` in `main`) with 128 + the signal number. On normal return it unsubscribes, stops the watcher, then restores the terminal.
- Out of scope: SIGQUIT (keeps Go's goroutine dump), SIGTSTP (job control is left to the shell) and SIGKILL (cannot be caught).

## Consequences
Key-file unlock is not in v1 (header has an unlock-method field for it). Decrypted entry fields are strings that cannot be wiped; see "Secret handling" for what is wiped and the residual limits. Vaults written with more than 256 MiB of Argon2 memory no longer open; the CLI never wrote such params (default 64 MiB), and the format version stays 1.
