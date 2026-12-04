# ADR-0010: One-time codes from TOTP secrets in notes

Status: accepted

## Context

`import` already keeps the TOTP secrets that other managers export, as a
`TOTP: otpauth://totp/...` line in the entry's notes (ADR-0007). Those
secrets were dead weight: nook could not turn them into codes, so users
still needed a separate authenticator.

Keeping a TOTP secret in the same vault as the password changes what the
second factor protects against: anyone who opens the vault (the master
password, or the agent's key while unlocked) gets both factors. A second
factor kept elsewhere still stops them. This is the user's choice to make;
nook stores nothing new for it.

## Decision

- No new stored field and no format change: the secret stays in the notes.
  `get --field totp` finds the first line that is an `otpauth://totp/` URI,
  or `TOTP: <URI or base32 secret>` (any case), and prints the current code.
  `get --copy --field totp` copies it; the pretty card shows it as a
  "One-time" row with the seconds left.
- Codes are RFC 6238 TOTP: SHA1, SHA256 or SHA512, 6 to 8 digits, any period
  from 1 to 3600 s, defaulting to SHA1, 6 digits and 30 s as `otpauth`
  does. The computation lives in the core package `internal/otp`, checked
  against the RFC's test vectors; parsing the notes and the URI (which needs
  `net/url`) stays in the adapter `internal/adapters/cli/totp`, fuzzed by
  `FuzzFindTOTP` because notes can come
  from another program's export.
- `otpauth://hotp/` (counter) keys are refused: a counter would have to be
  stored and advanced on every use.
- `--field totp` opens the notes and nothing else. The decoded secret is a
  byte buffer wiped after use; the URI line is parsed as a Go string, which
  cannot be wiped, like the other residuals ADR-0002 lists.

## Consequences

- An entry with a TOTP secret in its notes now serves both factors from one
  place. SECURITY.md says so.
- Notes that merely mention "TOTP:" at the start of a line are read as a
  secret; a line that is not one gives a clear error naming why.
- The plain block is unchanged; only the terminal card shows the code.
