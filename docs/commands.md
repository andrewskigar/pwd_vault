# Command reference

Every nook command, the scripting interface and the exit codes. For an
overview and installation, see the [README](../README.md); for the security
model and limitations, see [SECURITY.md](../SECURITY.md).

## Global flags

Every vault command accepts the global flags:

| Flag               | Meaning                                                              |
|--------------------|----------------------------------------------------------------------|
| `--vault string`   | path of the vault file                                               |
| `--password-stdin` | read the master password from the first line of stdin instead of prompting |
| `--no-agent`       | never use the unlock agent; always ask for the master password (a usage error with `unlock`, `lock` and `status`) |
| `--key-file string` | key file the vault needs besides the master password ([key file](#key-file)); `NOOK_KEY_FILE` when not given |
| `-h`, `--help`     | help for the command                                                 |
| `-v`, `--version`  | print the version (root command only): `nook version dev`        |

The examples below use `--password-stdin` with the obviously fake master
password `correct-horse-demo` so that the output shown is exactly what the
binary prints. Interactively, drop `--password-stdin` and the `printf`; with
the vault [unlocked](#unlock), `get`, `list`, `audit`, `add`, `update`,
`delete`, `rename` and `import` then ask for no master password at all.

### init

Create a new encrypted vault. No command-specific flags.

```console
$ printf '%s\n' correct-horse-demo | nook init --password-stdin
Created vault at /tmp/demo/vault.db
nook: note: key derivation: Argon2id with 256 MiB of memory, 16 passes and 4 threads, about 620ms on this machine
$ printf '%s\n' correct-horse-demo | nook init --password-stdin
nook: vault already exists at /tmp/demo/vault.db
```

`init` tunes the cost of deriving the key from the master password to the
machine it runs on: it times one derivation and raises memory, then passes,
until one takes about a second, never below 3 passes and 64 MiB. The note on
stderr says what it chose. Later commands keep that cost or raise it, never
lower it ([ADR-0008](adr/0008-argon2-calibration.md)).

Interactively, the master password is asked for twice. A master password
shorter than 8 characters fails with
`nook: master password must be at least 8 characters`.

A master password of 8-11 characters still creates the vault and exits 0, but
`init` then prints a warning to stderr. Stdout is unchanged, and the same
applies with `--password-stdin`. Characters are counted, not bytes. At 12 or
more characters, nothing is printed.

```console
$ printf '%s\n' demo-pw1 | nook init --password-stdin
Created vault at /tmp/demo/vault.db
nook: warning: a 8-character master password is weak; use at least 12
```

#### Key file

With the global `--key-file PATH`, the new vault also needs that file to
open, besides the master password, so a stolen vault file is useless without
it ([ADR-0011](adr/0011-key-file-unlock.md)). An existing file of any kind
(1 byte to 1 MiB) is used as it is; a missing one is created, owner-only, with
32 random bytes:

```console
$ printf '%s\n' correct-horse-demo | nook init --key-file /media/usb/vault.key --password-stdin
Created vault at /tmp/demo/vault.db
nook: note: key derivation: ...
nook: note: created key file /media/usb/vault.key; the vault cannot be opened without it, so keep a copy somewhere safe, apart from the vault
```

Every later master-password unlock then needs `--key-file PATH` or the
`NOOK_KEY_FILE` environment variable. An unlocked vault needs neither:
the agent holds the vault key. Without the key file a command exits 1 with
`nook: this vault needs its key file; pass --key-file PATH`, a key file
for a vault that uses none gives
`nook: this vault does not use a key file; leave out --key-file`, and a
wrong key file gives the usual unlock error. `passwd` can switch or drop the
key file, or add one to an existing vault ([passwd](#passwd)). Losing the key
file loses the vault: keep a copy apart from the vault.

### add

`nook add <name> [flags]`: add an entry. Its password is prompted (twice)
or generated, never taken from flags.

| Flag                | Default | Meaning                                         |
|---------------------|---------|-------------------------------------------------|
| `--kind string`     | `site`  | entry kind: `site`, `card`, `note` or `other`   |
| `--username string` |         | user name or login (visible in the process list) |
| `--url string`      |         | address of the resource (visible in the process list; put URLs with tokens in notes) |
| `--notes string`    |         | free-form notes (visible in the process list; use `--notes-stdin` for secrets) |
| `--notes-stdin`     | off     | read the notes from the next stdin line with `--password-stdin`, otherwise from a hidden prompt; not with `--notes` |
| `--expires string`  |         | expiry date, `YYYY-MM-DD`                       |
| `--generate`        | off     | generate a random entry password instead of prompting |
| `--length int`      | `20`    | password length (requires `--generate`)         |
| `--no-symbols`      | off     | leave out symbol characters (requires `--generate`) |
| `--no-ambiguous`    | off     | leave out look-alike characters `O0o1lI` (requires `--generate`) |
| `--words int`       | `6`     | generate a passphrase of this many words (4 to 20) instead (requires `--generate`; not with `--length`, `--no-symbols` or `--no-ambiguous`) |

```console
$ printf '%s\n%s\n' correct-horse-demo example-entry-pw | nook add github --username alice --url https://github.com --expires 2027-01-31 --password-stdin
Added "github"
$ printf '%s\n' correct-horse-demo | nook add bank --generate --length 24 --kind card --password-stdin
Added "bank"
(generated password; view it with: nook get bank --show)
```

A generated password is never printed by `add`; use the hint to view it. Adding
a name that already exists fails with `nook: entry "Bank" already exists`.
Names match ignoring case and how accents are encoded: `bank` and `Bank`,
`Straße` and `STRASSE`, or `café` typed either way are the same entry.

The entry password, username, URL and notes must be valid UTF-8, whether they
come from a flag, a stdin line or a prompt. Anything else is a usage error
(exit 2) and nothing is saved, for example
`nook: password must be valid UTF-8: invalid input`; the value itself is
never printed. A bad `--username`, `--url` or `--notes` is rejected before any
prompt. NUL bytes are allowed and stored exactly. The same rules apply to
`update`.

Sizes: a name is 1 to 128 characters (surrounding spaces are trimmed, and no
control characters), a username at most 256 bytes, a URL at most 2048 bytes,
a password at most 1024 bytes and notes at most 8192 bytes. A longer value is
a usage error (exit 2) naming the field and the limit, for example
`nook: name must be 1 to 128 characters: invalid input`.

### get

`nook get <name> [flags]`: print an entry, with the password masked.
Timestamps are RFC 3339 in UTC. On a terminal it shows a styled card instead
(see [Terminal view](#terminal-view)); the format below is what scripts and
pipes get.

| Flag             | Meaning                           |
|------------------|-----------------------------------|
| `--show`         | print the password in clear text  |
| `--field string` | print only this field's value and a newline: `password`, `username`, `url`, `notes`, `kind`, `name`, `created`, `updated`, `expires` or `totp` (the current one-time code, see [One-time codes](#one-time-codes)) |
| `--json`         | print the entry as one JSON object on one line, with the password masked unless `--show` |
| `--copy`         | copy the password, or with `--field` that field, to the clipboard and clear it after `--clear-after` |
| `--clear-after duration` | how long `--copy` keeps the password on the clipboard, as a Go duration such as `45s` or `2m`: above 0 and at most `10m` (default `30s`; requires `--copy`) |

With `--field`, `created` and `updated` are RFC 3339 in UTC, `expires` is
`YYYY-MM-DD` (or empty), `name` is the name as stored, and `notes` are printed
raw, even across lines. An empty value prints just the newline.
`--field password` prints the password in clear text without `--show`; no other
field reveals it. An unknown field is a usage error (exit 2) that lists the
valid names, and so is `--show` with `--field`, or `--field` with `--json`.

With `--json` (see [Machine-readable output](#machine-readable-output)):

```console
$ printf '%s\n' correct-horse-demo | nook get github --json --password-stdin
{"name":"github","kind":"site","username":"alice","password":"********","url":"https://github.com","notes":"","created":"2026-11-20T20:34:28Z","updated":"2026-11-20T20:34:28Z","expires":"2027-01-31"}
```

```console
$ printf '%s\n' correct-horse-demo | nook get github --password-stdin
Name:     github
Kind:     site
Username: alice
Password: ********
URL:      https://github.com
Notes:    
Created:  2026-11-20T20:34:28Z
Updated:  2026-11-20T20:34:28Z
Expires:  2027-01-31
```

With `--show`, the `Password:` line holds the real password
(here `example-entry-pw`).

With `--copy`, the password goes to the clipboard instead of the screen:

```console
$ nook get github --copy
Master password:
Name:     github
Kind:     site
Username: alice
Password: ********
URL:      https://github.com
Notes:    
Created:  2026-11-20T20:34:28Z
Updated:  2026-11-20T20:34:28Z
Expires:  2027-01-31
Password copied to the clipboard; it will be cleared in 30s (Ctrl+C clears it now)
Clipboard cleared.
```

- The vault is unlocked and the entry found first, so a wrong master password,
  a missing vault or an unknown name never touches the clipboard. The master
  password is wiped before the password is copied.
- stdout gets the usual masked block; the notice and `Clipboard cleared.` go
  to stderr. The password itself is never printed.
- The command stays in the foreground for `--clear-after` (one notice, no
  ticker), then reads the clipboard back. If it still holds the password
  (one trailing newline is ignored), nook clears it and prints
  `Clipboard cleared.`. If you copied something else in the meantime, it is
  left alone and nook prints
  `The clipboard changed since the copy, so it was not cleared.`. If the
  clipboard cannot be read back, it is cleared anyway, after a
  `nook: warning: could not read the clipboard back (...); clearing it anyway`
  line.
- Ctrl+C, SIGTERM or SIGHUP during the countdown clears the clipboard at once
  (with the same rule), prints `nook: interrupted` and exits 130, 143 or
  129. A second signal ends the process without clearing.
- A failure to copy exits 1 with `nook: copy to clipboard: <reason>`,
  before anything is printed. A failure to clear exits 1 with
  `nook: could not clear clipboard: <reason>`, even after Ctrl+C, because
  the password is still on the clipboard.
- A password containing a NUL byte is refused with exit 1, because the
  clipboard would not hold it exactly; use `--field password` or `--show` for
  it. Such a password can only come from a `--password-stdin` line (the hidden
  prompt drops control bytes). Entry passwords are always valid UTF-8, since
  anything else is rejected when it is entered.
- With `--field`, `--copy` copies that field instead of the password, for
  example `get github --copy --field username`, and prints nothing on stdout
  (so copied notes never reach the screen); stderr says
  `Username copied to the clipboard; ...`. It opens only the secret it copies,
  and the countdown and the clear work as for the password. A field with no
  value is refused with exit 1:
  `nook: entry "github" has no username to copy`.
- `--copy` with `--json` or `--show`, `--clear-after` without `--copy`, and a
  `--clear-after` of 0 or less or over `10m` are usage errors (exit 2), so
  the clear can never be turned off.
- Windows uses the Win32 clipboard and marks the copy as excluded from
  clipboard history (Win+V), cloud clipboard sync and clipboard monitors.
  macOS runs `pbcopy` and `pbpaste`. Linux and the BSDs run `wl-copy` and
  `wl-paste` when `WAYLAND_DISPLAY` is set, otherwise `xclip` or `xsel` when
  `DISPLAY` is set; with neither variable set, or no tool installed, the copy
  fails with exit 1.

When the entry is past its expiry date, every form of `get` also prints
`nook: note: "github" expired after 2027-01-31` on stderr. The expiry
date is the last valid day, and today is your computer's local day; stdout
and the exit code are unchanged, so scripts reading a field are not
affected.

#### One-time codes

If an entry's notes hold a TOTP secret (the second factor an authenticator
app shows), `get --field totp` prints the current code and
`get --copy --field totp` copies it. The secret is the first notes line that
is an `otpauth://totp/...` URI, or `TOTP: <URI or base32 secret>` in any
case, which is how `import` keeps them; spaces and missing `=` padding in a
base32 secret are fine.

To add one, type a line such as `TOTP: JBSW Y3DP EHPK 3PXP` at the hidden
`Notes:` prompt of `update --notes-stdin`, which keeps the secret off the
command line (it replaces the entry's notes, so include anything you want to
keep):

```console
$ nook update github --notes-stdin
Notes:
Updated "github"
$ nook get github --field totp
<the current 6-digit code>
```

Codes follow RFC 6238: SHA1, SHA256 or SHA512, 6 to 8 digits, any period, with
the usual SHA1, 6 digits and 30 seconds unless the URI says otherwise. On a
terminal, stderr adds how long the code stays valid, and the card from a plain
`get` shows it as a `One-time` row. An entry without a secret exits 1 with
`nook: entry "github" has no TOTP secret in its notes ...`; an unusable
one (a counter-based `otpauth://hotp/` key, a secret that is not base32, a
digit count outside 6 to 8) exits 1 naming why. Keeping the second factor in
the same vault as the password is a trade-off; see
[SECURITY.md](../SECURITY.md#limitations) and
[ADR-0010](adr/0010-totp-codes-from-notes.md).

### list

`nook list [query] [flags]`: list entries as a table sorted by name.
On a terminal the table is styled (see [Terminal view](#terminal-view)).
Passwords are never shown; dates are `YYYY-MM-DD`. With a query, only entries
whose name, username or URL contains it, ignoring case, are listed; notes are
never searched.

| Flag            | Meaning                                                   |
|-----------------|-----------------------------------------------------------|
| `--kind string` | only list entries of this kind: `site`, `card`, `note` or `other` |
| `--json`        | print the entries as one JSON array on one line (`[]` when none), without passwords or notes |
| `--expiring int` | only list entries whose expiry date is at most this many days from today, expired ones included: `0` lists those expired or expiring today, `30` adds the next 30 days (0 to 36500) |

```console
$ printf '%s\n' correct-horse-demo | nook list --password-stdin
NAME    KIND  USERNAME  UPDATED     EXPIRES
bank    card            2026-11-20
github  site  alice     2026-11-20  2027-01-31
$ printf '%s\n' correct-horse-demo | nook list --kind note --password-stdin
No entries.
$ printf '%s\n' correct-horse-demo | nook list --kind card --json --password-stdin
[{"name":"bank","kind":"card","username":"","url":"","created":"2026-11-20T20:35:02Z","updated":"2026-11-20T20:35:02Z","expires":""}]
$ printf '%s\n' correct-horse-demo | nook list --expiring 90 --password-stdin
NAME    KIND  USERNAME  UPDATED     EXPIRES
github  site  alice     2026-11-20  2027-01-31
```

`No entries.` goes to stderr (exit 0), so a pipe reading stdout sees nothing.
With `--json`, no matches print `[]` on stdout and no notice.

When `get`, `update`, `delete` or `rename` find no entry by the name given,
the error names up to three similar ones:
`nook: entry "githb" not found; did you mean "github"?`

### audit

`nook audit [flags]`: check the vault offline and list what to fix:

- **Reused passwords**: entries that share one password, one group per line.
- **Short passwords**: fewer than 12 characters (characters, not bytes).
- **Expired**: entries whose expiry date is past. The expiry date itself is
  the last valid day, so an entry expiring today is not listed yet.

Only `site` and `other` entries' passwords are compared and measured: a card
holds a PIN and a note holds text. Expiry is checked for every kind. `audit`
decrypts every password it checks, compares them in memory, wipes them, and
prints none; nothing is sent anywhere. With the vault unlocked it uses the
agent's key like `get`. No arguments. It exits 0 whatever it finds; use
`--json` to act on the findings in a script.

| Flag     | Meaning                                                  |
|----------|----------------------------------------------------------|
| `--json` | print the findings as one JSON object on one line: `checked`, `reused` (arrays of names), `short` (names) and `expired` (objects with `name` and `expires`), each always present, `[]` when empty |

```console
$ printf '%s\n' correct-horse-demo | nook audit --password-stdin
Checked 3 passwords.

Reused passwords (each line shares one password):
  github, gitlab

Short passwords (under 12 characters):
  router

Expired:
  bank (expired after 2026-10-31)
$ printf '%s\n' correct-horse-demo | nook audit --json --password-stdin
{"checked":3,"reused":[["github","gitlab"]],"short":["router"],"expired":[{"name":"bank","expires":"2026-10-31"}]}
```

A vault with nothing to fix prints `Checked N passwords.` and
`No problems found.`

### update

`nook update <name> [flags]`: change an entry. Only the flags you give are
changed; an explicitly empty value (for example `--notes ""`) clears that
field.

| Flag                | Default | Meaning                                         |
|---------------------|---------|-------------------------------------------------|
| `--kind string`     |         | new entry kind: `site`, `card`, `note` or `other` |
| `--username string` |         | new user name; empty clears it (visible in the process list) |
| `--url string`      |         | new address; empty clears it (visible in the process list; put URLs with tokens in notes) |
| `--notes string`    |         | new notes; empty clears them (visible in the process list; use `--notes-stdin` for secrets) |
| `--notes-stdin`     | off     | read the notes from the next stdin line with `--password-stdin`, otherwise from a hidden prompt; an empty line clears them; not with `--notes` |
| `--expires string`  |         | new expiry date, `YYYY-MM-DD`; empty clears it  |
| `--change-password` | off     | prompt for a new entry password                 |
| `--generate`        | off     | generate a random entry password instead of prompting |
| `--length int`      | `20`    | password length (requires `--generate`)         |
| `--no-symbols`      | off     | leave out symbol characters (requires `--generate`) |
| `--no-ambiguous`    | off     | leave out look-alike characters `O0o1lI` (requires `--generate`) |
| `--words int`       | `6`     | generate a passphrase of this many words (4 to 20) instead (requires `--generate`; not with `--length`, `--no-symbols` or `--no-ambiguous`) |

`--change-password` and `--generate` are mutually exclusive. nook unlocks
the vault and finds the entry first, so a wrong master password, a missing vault
or an unknown name fails before you are asked for (or it generates) the new
password.

```console
$ printf '%s\n' correct-horse-demo | nook update github --username bob --password-stdin
Updated "github"
$ printf '%s\n%s\n' correct-horse-demo new-entry-pw | nook update github --change-password --password-stdin
Updated "github"
$ printf '%s\n' correct-horse-demo | nook update github --generate --password-stdin
Updated "github"
(generated password; view it with: nook get github --show)
$ printf '%s\n' correct-horse-demo | nook update github --password-stdin
nook: no changes requested; give a field flag, --change-password or --generate
Run 'nook --help' for usage.
```

### delete

`nook delete <name> [flags]`: delete an entry after a `y/N` confirmation.
The vault is unlocked and the entry found before the question is asked.

| Flag    | Meaning                                  |
|---------|------------------------------------------|
| `--yes` | delete without asking for confirmation   |

```console
$ printf '%s\ny\n' correct-horse-demo | nook delete bank --password-stdin
Delete entry "bank"? [y/N] Deleted "bank"
$ printf '%s\n' correct-horse-demo | nook delete github --yes --password-stdin
Deleted "github"
```

The question is written to stderr. Only `y` or `yes` (any case) confirms;
anything else, including no answer, fails with `nook: deletion aborted`
(exit 1).

### rename

`nook rename <name> <new-name>`: give an entry a new name, keeping its
password, every other field and its creation time; the update time is
stamped. A change of case alone (`github` to `GitHub`) is a rename. Renaming
onto another entry's name fails (exit 1) and saves nothing.

```console
$ printf '%s\n' correct-horse-demo | nook rename github "GitHub Work" --password-stdin
Renamed "github" to "GitHub Work"
```

### import

`nook import <file.csv> [flags]`: add the entries of a CSV export from
another password manager. Columns are matched by their header names, in any
order and case, so the exports of Chrome, Edge, Firefox, Safari, Bitwarden,
KeePassXC, 1Password and LastPass work as they are, and so does a
`nook export`.

| Flag                    | Meaning |
|-------------------------|---------|
| `--on-duplicate string` | a row whose name another entry has: `rename` (default; add it as `name (2)`), `skip`, or `fail` (import nothing) |
| `--dry-run`             | print what would be imported and save nothing |

- The file is read and checked before the master password is asked for.
  Every row must be valid, or nothing is saved (exit 2, naming the row).
- A row identical to a stored entry (same kind, username, password, URL,
  notes and expiry), including one an earlier import renamed, is not added
  again, so importing the same file twice adds nothing.
- Rows without a password (secure notes, for example) are skipped and
  listed; columns no field takes (folder, group, custom fields) are ignored
  and listed. A row with no name takes its URL's host. One-time-password
  secrets (`totp` columns) are appended to the notes as `TOTP: ...`, where
  `get --field totp` turns them into codes ([One-time codes](#one-time-codes)).
- All entries are saved at once, with the same
  [concurrent-change rule](../SECURITY.md#security-model) as other commands.

```console
$ printf '%s\n' correct-horse-demo | nook import chrome.csv --password-stdin
Imported 2 entries into /home/me/.config/nook/vault.db.
  "github" added as "github (2)"
nook: warning: chrome.csv holds your passwords in plain text; delete it when you are done
```

### export

`nook export <file.csv>`: write every entry, passwords and notes
included, to a new CSV file with the columns
`name,kind,username,password,url,notes,expires_on`.

- It always asks for the master password, never the unlock agent's key: a
  plain-text copy of everything needs proof that you know it, as `passwd`
  does.
- The file is created only you can read (mode 0600, or on Windows the same
  protected ACL as the vault) before anything is written, and an existing
  file is never overwritten (exit 1).
- The file is plain text. Import it where you need it, then delete it. Open
  it in a password manager, not a spreadsheet: values are written as
  stored, and a spreadsheet may run one starting with `=` as a formula.

### passwd

`nook passwd [flags]`: change the master password and re-encrypt the
vault. No arguments.

| Flag                    | Meaning |
|-------------------------|---------|
| `--new-key-file string` | the vault needs this key file from now on (created if missing); also adds a key file to a vault that had none |
| `--no-key-file`         | the vault stops needing a key file |

Without either flag, a vault that needs a key file keeps needing the same one
(give it with `--key-file` as usual). The two flags together are a usage error
(exit 2). Changing only the key file, with the same password typed again,
counts as a change.

```console
$ printf '%s\n%s\n' correct-horse-demo new-horse-demo-pw | nook passwd --password-stdin
Master password changed for vault at /tmp/demo/vault.db
```

With `--password-stdin`, line 1 is the current master password and line 2 the
new one, which is not confirmed (as with `init`). Interactively, `passwd` asks
for `Master password: `, then `New master password: ` and
`Repeat new master password: `.

`passwd` always asks for the current master password, even when the vault is
unlocked: it never uses the unlock agent's key, so a stolen vault key cannot
lock you out.

The vault is unlocked first, so a wrong current password or a missing vault
fails before the new password is asked for (or line 2 is read). The whole vault
is then saved under the new password in one atomic save, with a new vault key
(every entry's password and notes are re-encrypted for it), a fresh salt and
nonces, and the stronger of the stored Argon2id cost and the defaults. If the
command fails or is interrupted, nothing is saved and the old password still
works.

The old vault key no longer opens the vault, so after a successful change
`passwd` tells the unlock agent to forget the vault; run `unlock` again to go
on without prompts. With `--password-stdin` or `--no-agent`, `passwd` leaves
the agent alone: the stale key it may still hold is forgotten the next time a
command tries it.

The new password follows the `init` rules. Under 8 characters it fails with
`nook: master password must be at least 8 characters` (exit 1). With 8-11
characters the change is made and a warning is printed to stderr afterwards:

```console
$ printf '%s\n%s\n' correct-horse-demo demo-pw2 | nook passwd --password-stdin
Master password changed for vault at /tmp/demo/vault.db
nook: warning: a 8-character master password is weak; use at least 12
```

The new password must also differ from the current one. Otherwise `passwd`
fails with `nook: new master password is the same as the current one`
(exit 1) and writes nothing. Two different new passwords at the prompts fail
with `nook: master passwords do not match`.

`passwd` changes only the vault file at the vault path. Older copies of it
(backups, sync-folder versions, snapshots) still open with the old password;
see [Limitations](../SECURITY.md#limitations).

### unlock

`nook unlock [flags]`: unlock the vault for a while. `unlock` asks for the
master password once and hands the vault key to the unlock agent, a background
nook process that it starts when none is running. Until the vault locks
again, `get`, `list`, `audit`, `add`, `update`, `delete`, `rename` and
`import` run with no master-password prompt, and shell completion offers entry names.
`passwd` and `export` always ask for the master password. No arguments.

| Flag              | Default | Meaning                                         |
|-------------------|---------|-------------------------------------------------|
| `--idle duration` | `15m`   | lock again after this long without a command, as a Go duration such as `30m`: above 0 and at most `8h` |
| `--max duration`  | `8h`    | lock again this long after `unlock` at the latest, however often the vault is used: above 0 and at most `24h`, and not below `--idle` |

```console
$ printf '%s\n' correct-horse-demo | nook unlock --password-stdin
Unlocked vault at /tmp/demo/vault.db; it locks after 15m idle or 8h at most.
$ nook list
NAME    KIND  USERNAME  UPDATED     EXPIRES
bank    card            2026-11-20
github  site  alice     2026-11-20  2027-01-31
$ printf '%s\n' correct-horse-demo | nook unlock --idle 30m --max 1h30m --password-stdin
Unlocked vault at /tmp/demo/vault.db; it locks after 30m idle or 1h30m at most.
```

- Interactively, `unlock` asks for `Master password: `. With
  `--password-stdin` it reads the first stdin line; `unlock` is the one
  command where `--password-stdin` still talks to the agent.
- The flags are checked before any prompt or file access. These are usage
  errors (exit 2) and nothing reaches the agent:
  - `nook: --idle must be greater than 0 and at most 8h`
  - `nook: --max must be greater than 0 and at most 24h`
  - `nook: --idle must not be greater than --max`
  - an unparsable value, for example
    `nook: invalid argument "abc" for "--idle" flag: time: invalid duration "abc"`
  - `nook: --no-agent cannot be used with unlock`
- The vault is then opened as `get` opens it: a wrong master password or a
  missing vault fails with the same message (exit 1), and no agent is started
  or told anything. The exposure warning is printed as with other commands.
- If the agent cannot be started or reached, or its pipe or socket belongs to
  another user, `unlock` exits 1 with
  `nook: could not start or reach the unlock agent: <reason>`. On Unix
  systems other than Linux, macOS and FreeBSD there is no agent, so `unlock`
  always fails this way.
- Running `unlock` again replaces the key and restarts both timers. Each
  command run with the key restarts the idle timer only.
- Each vault is unlocked on its own, by its absolute path with symlinks
  resolved: `--vault ./vault.db` and `--vault /tmp/demo/vault.db` name the
  same vault, and unlocking one vault never unlocks another.

With the vault unlocked:

- `get`, `list`, `audit`, `add`, `update`, `delete`, `rename` and `import`
  ask the agent for the key first.
  When it opens the vault they skip the master-password prompt; output, exit
  codes and warnings are the same as with the prompt. `add` and `update` still
  ask for an entry password when they need one, and `delete` still asks `y/N`
  (from the first stdin line when stdin is not a terminal). Saves made with
  the key skip Argon2id.
- If the key no longer opens the vault (after a `passwd` in another terminal,
  or an older file restored), the command tells the agent to forget it and
  asks for the master password as usual.
- If the vault file is gone, the command fails with
  `nook: no vault at <path>; run "nook init" first` without prompting.
- With no agent running, no key for this vault, or an agent that cannot be
  reached, the command asks for the master password and prints nothing extra.
- `init`, `passwd` and `export` never use the key. A command run with
  `--password-stdin` or `--no-agent` does not contact the agent, except
  `unlock`, `lock` and `status`, which exist to talk to it (and refuse
  `--no-agent`).
- The agent hands the key only to the nook executable file it was started
  from (not on FreeBSD). Another nook build gets no key and asks for the
  master password; run `lock`, then `unlock` with that build, to switch.

### lock

`nook lock`: lock every unlocked vault. The agent wipes every key and
exits. No command-specific flags and no arguments.

```console
$ nook lock
All vaults locked.
$ nook lock --vault ~/work.db
Locked vault at /home/alice/work.db.
```

With `--vault PATH`, only that vault is locked: the agent wipes its key and
keeps the others (it exits if that was its last key). `NOOK_VAULT` alone
does not narrow `lock`; without `--vault` it always locks everything.

With no agent running, nothing is unlocked: `lock` prints the same line and
exits 0. If the agent cannot be reached, for example because its pipe or
socket belongs to another user, `lock` exits 1 with
`nook: could not reach the unlock agent: <reason>`.
`nook: --no-agent cannot be used with lock` is a usage error (exit 2).

### status

`nook status`: tell whether the vault is unlocked and when it locks. It
asks for no password, does not count as a use (the idle timer keeps
running), and works without the vault file. No command-specific flags and no
arguments.

```console
$ nook status
Vault at /home/alice/.config/nook/vault.db is unlocked; it locks in 14m32s if unused, in 7h59m at the latest.
$ nook lock
All vaults locked.
$ nook status
Vault at /home/alice/.config/nook/vault.db is locked.
```

When both deadlines fall together it prints `it locks in <time>.` A vault
with no agent running, or on a platform without one, is locked (exit 0). An
agent that cannot be reached exits 1 with
`nook: could not reach the unlock agent: <reason>`, and `--no-agent` is a
usage error (exit 2).

### generate

`nook generate [flags]`: print a random password or passphrase. Needs no vault and no
master password.

| Flag             | Default | Meaning                                   |
|------------------|---------|-------------------------------------------|
| `--length int`   | `20`    | password length, 8 to 256                 |
| `--no-symbols`   | off     | leave out symbol characters               |
| `--no-ambiguous` | off     | leave out look-alike characters `O0o1lI`  |
| `--words int`    | `6`     | print a passphrase of this many words, 4 to 20, instead of a password; not with the three flags above |

```console
$ nook generate --length 16
<16 random characters>
$ nook generate --length 6
nook: length 6 must be between 8 and 256: invalid input
Run 'nook --help' for usage.
```

Lengths 8 to 11 are accepted with a warning on stderr, for example
`nook: warning: a 10-character password is weak; use at least 12`. The
same rules apply to `--length` on `add` and `update`.

With `--words`, the passphrase is that many words drawn uniformly from a
built-in list of 2048 common English words (3 to 8 letters, so 11 bits per
word) and joined by `-`, for example `maple-orbit-velvet-canyon-pledge-sunny`.
The default 6 words give 66 bits; 4 words are accepted with
`nook: warning: a 4-word passphrase is weak; use at least 5 words`. A
passphrase is easier to type and remember, for a master password or a Wi-Fi
key. `add --generate --words N` and `update --generate --words N` store one
as the entry password; `--words` without `--generate` there is a usage error.

### completion

`nook completion bash|zsh|fish|powershell`: print a shell completion
script. Load it as your shell expects, for example
`source <(nook completion bash)` in `~/.bashrc`, or
`nook completion powershell | Out-String | Invoke-Expression` in your
PowerShell profile. Commands and flags then complete, and while the vault is
[unlocked](#unlock), so do entry names for `get`, `update`, `delete` and
`rename`. Completion never asks for the master password: with the vault
locked, or with `--no-agent`, it offers no names.

## Terminal view

When stdout is a terminal, `get` (without `--field` or `--json`) and `list`
(without `--json`) show a styled view for people: the entry as a card with
aligned rows, a dash for empty values, notes indented under their first line
and the current one-time code when the notes hold a TOTP secret; the list as a table with a rule under the header, each kind in its own
colour, a count, and how far off each expiry date is (red once expired,
yellow within 30 days). Control characters in stored text are shown as
the replacement character (`U+FFFD`) there, so an imported value cannot
drive the terminal.

Everything else keeps the plain format shown in this reference: output into
a pipe or a file, `--json`, `--field`, and any terminal when `NO_COLOR` is set
to a non-empty value or `TERM=dumb`. Scripts therefore never see colour codes.

## Scripting

With `--password-stdin`, nook reads secrets from stdin, one per line, in
this order:

| Command                                    | Line 1          | Line 2                        | Line 3 |
|--------------------------------------------|-----------------|-------------------------------|--------|
| `init`                                     | master password | (none; not confirmed)         |        |
| `add` (without `--generate`)               | master password | entry password                |        |
| `add --notes-stdin`                        | master password | entry password                | notes  |
| `add --generate`                           | master password | (none)                        |        |
| `add --generate --notes-stdin`             | master password | notes                         |        |
| `update --change-password`                 | master password | new entry password            |        |
| `update --change-password --notes-stdin`   | master password | new entry password            | notes  |
| `update` (other flags)                     | master password | (none)                        |        |
| `update --notes-stdin` (other flags)       | master password | notes                         |        |
| `delete` (without `--yes`)                 | master password | confirmation answer, e.g. `y` |        |
| `passwd`                                   | master password | new master password (not confirmed) |  |
| `get`, `list`, `audit`, `delete --yes`     | master password | (none)                        |        |
| `unlock`                                   | master password | (none)                        |        |
| `rename`, `import`, `export`              | master password | (none)                        |        |

- `--password-stdin` and `--no-agent` keep a command away from the unlock
  agent: no key is asked for or forgotten, so an unlocked vault changes
  nothing and line 1 is still the master password. The exceptions are the
  agent's own commands: `unlock --password-stdin` hands the key to the agent,
  and `lock` and `status` read no stdin at all.
- A trailing `\r` is stripped, so CRLF input works.
- An empty or missing secret line is an error:
  `nook: no password provided on stdin`.
- An entry password or notes line that is not valid UTF-8 is a usage error
  (exit 2): nothing is saved and no later line is read after a rejected
  password. NUL bytes are kept.
- The notes line is one line and is read last, after every secret the command
  already reads, so adding `--notes-stdin` never moves the other lines. An
  empty or missing notes line means empty notes: `add` stores none and `update`
  clears them, like `--notes ""`. `--notes` and `--notes-stdin` together are a
  usage error (exit 2).
- Prompts and notices go to stderr, so stdout carries only results.
- Without `--password-stdin`, secrets are read from a hidden terminal prompt.
  If stdin is not a terminal the command fails with
  `nook: no terminal available; use --password-stdin`. (For `delete`
  without `--password-stdin`, the confirmation answer is read from stdin.)
  The same holds for `--notes-stdin`, which then asks once at a hidden
  `Notes: ` prompt after the passwords, with no confirmation. With the vault
  unlocked, no master password is read at all (except by `passwd` and
  `export`, which always ask), and the command fails this way only if it still
  needs another secret.

Example:

```sh
export NOOK_VAULT=/tmp/demo/vault.db
printf '%s\n' "$MASTER" | nook init --password-stdin
printf '%s\n%s\n' "$MASTER" "$ENTRY_PW" | nook add github --username alice --password-stdin
printf '%s\n%s\n%s\n' "$MASTER" "$CARD_PW" "$PIN" | nook add bank --kind card --password-stdin --notes-stdin
printf '%s\n' "$MASTER" | nook list --password-stdin
```

Keep real secrets out of shell history: load `$MASTER`, `$ENTRY_PW` and `$PIN`
from a protected file or a secret manager rather than typing them literally.

Flag values are not secret. `--username`, `--url` and `--notes` end up in your
shell history and are visible to other local users while the command runs: in
`ps` output on Unix and in the process command line on Windows (Task Manager,
`Get-CimInstance Win32_Process`). Put PINs, recovery codes and other secret
notes in through `--notes-stdin`, and store a URL that carries a token or key as
notes rather than with `--url`.

### Reading one value

`get --field` prints one bare value with no label, so a script needs no
parsing:

```console
$ printf '%s\n' correct-horse-demo | nook get github --field username --password-stdin
alice
```

`--field password` prints the entry password itself, in clear text, to stdout.
A missing entry or a wrong master password leaves stdout empty and exits 1.

### Machine-readable output

`get --json`, `list --json` and `audit --json` print compact JSON, one line
ending in a newline, for `jq` and other tools:

- `get <name> --json` prints one object with the keys `name`, `kind`,
  `username`, `password`, `url`, `notes`, `created`, `updated` and `expires`,
  in that order. Every key is always present and every value is a string.
- `list --json` prints an array sorted by name, like the table. Each element
  has `name`, `kind`, `username`, `url`, `created`, `updated` and `expires`.
  It never contains passwords or notes (notes can be secret, see
  `--notes-stdin`). `--kind` and a query still filter. No matches print `[]`
  (exit 0), with no `No entries.` notice.
- `audit --json` prints one object with `checked` (a number), `reused` (an
  array of arrays of names), `short` (an array of names) and `expired` (an
  array of objects with `name` and `expires`), each always present. It never
  contains passwords.
- `created` and `updated` are RFC 3339 in UTC; `expires` is `YYYY-MM-DD`, or
  `""` when unset.
- The password is `"********"` unless you add `--show`. For the bare password,
  use `--field password`.
- `<`, `>` and `&` are not escaped; newlines in notes are escaped as `\n`, so
  the output stays on one line.
- Warnings (such as an exposed vault file) go to stderr, so stdout always
  parses. A missing entry or a wrong master password leaves stdout empty and
  exits 1.

```sh
printf '%s\n' "$MASTER" | nook list --json --password-stdin | jq -r '.[].name'
```

## Exit codes and errors

| Code | Meaning |
|------|---------|
| `0`  | success |
| `1`  | runtime failure: wrong master password, missing vault, entry not found or already exists, aborted delete, vault changed since it was unlocked, a rejected new master password (too short, the same as the current one, or not confirmed), clipboard copy or clear failed (or the password cannot be copied safely), the unlock agent could not be started or reached (`unlock`, `lock`, `status`), an import name clash under `--on-duplicate fail`, an import file that cannot be opened, an export file that already exists, a key file that is missing, empty, unreadable or not used by the vault, no usable TOTP secret for `--field totp`, an empty field for `--copy --field`, I/O error |
| `2`  | usage error: unknown command or flag, wrong number of arguments, invalid name, kind, date, length, word count, `--clear-after`, `--idle`, `--max`, `--expiring` or `--on-duplicate`, a name, username, URL, password or notes over its size limit, an entry password, username, URL or notes that is not valid UTF-8 (from a flag, stdin, a prompt or an import row), an unreadable or invalid import file (naming the row), `rename` to the name the entry already has, `--no-agent` with `unlock`, `lock` or `status`, `--new-key-file` with `--no-key-file`, conflicting or missing flags |
| `129` | interrupted by SIGHUP (the terminal was closed; not on Windows); nothing was saved. During the `get --copy` countdown the clipboard is cleared first |
| `130` | interrupted: Ctrl+C at a prompt or while the command ran; nothing was saved. During the `get --copy` countdown the clipboard is cleared first |
| `143` | interrupted by SIGTERM (on Windows also console close, logoff or shutdown); nothing was saved. During the `get --copy` countdown the clipboard is cleared first |

Errors are printed to stderr as `nook: <message>`; usage errors add
`Run 'nook --help' for usage.` Common messages:

```text
nook: cannot unlock vault: wrong master password or corrupted file
nook: no vault at /tmp/demo/vault.db; run "nook init" first
nook: entry "nope" not found
nook: entry "githb" not found; did you mean "github"?
nook: vault changed since it was unlocked; nothing was saved; run the command again
nook: out.csv already exists; export never overwrites a file
nook: copy to clipboard: no clipboard tool found; install wl-clipboard, xclip or xsel
nook: could not clear clipboard: <reason>
nook: could not start or reach the unlock agent: <reason>
nook: could not reach the unlock agent: <reason>
nook: interrupted
```

The unlock message is the same for a wrong password and a damaged or tampered
file, by design.

The "vault changed" message (exit 1) means another nook process changed
the same entry after this command unlocked the vault, for example an `update`
of `github` in a second terminal while this one waited for a password to
delete it, or kept saving through three tries. Nothing was saved, so the other
change is kept; look at the entry and run the command again if you still want
yours. A change to a different entry is not a conflict: it is kept and yours
is saved on top of it.
`nook: interrupted` means you pressed Ctrl+C (exit 130), or the process
received SIGTERM (exit 143) or SIGHUP (exit 129); nothing was saved. During
the `get --copy` countdown, `Clipboard cleared.` comes first: the clipboard was
cleared before the exit. If that clear fails, the exit code is 1 with
`nook: could not clear clipboard: <reason>` instead, because the password
is still on the clipboard.

