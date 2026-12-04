# Developing nook

How to test, lint and find your way around the code. For what nook does,
see the [README](../README.md); for building it, [install.md](install.md).
AI coding agents start from [AGENTS.md](../AGENTS.md).

## Checks

```sh
go test ./...
go vet ./...
golangci-lint run
govulncheck ./...
```

- Fuzz targets cover the inputs nook trusts least: the vault file and its
  per-entry secrets (`FuzzOpen`, `FuzzTamperedFileIsRefused`,
  `FuzzDecodeVault`, `FuzzOpenSecret` in `internal/adapters/encfile`), the
  agent protocol (`FuzzReadFrame`, `FuzzDecodeRequest`, `FuzzDecodeAnswer` in
  `internal/adapters/agent`), import files (`FuzzReadCSV` in
  `internal/adapters/transfer`), the raw-mode secret prompt, the shell quoting
  of the `view it with` hint and the TOTP secrets found in notes
  (`FuzzReadSecretLine` in `internal/adapters/cli/terminal`, `FuzzShellQuote`
  in `internal/adapters/cli`, `FuzzFindTOTP` in `internal/adapters/cli/totp`).
  Their
  seeds run with `go test ./...`; explore with, for example,
  `go test -run '^$' -fuzz '^FuzzOpen$' -fuzztime 1m ./internal/adapters/encfile`.
  Commit any input it finds (under the package's `testdata/fuzz/`) with the
  fix, as a regression seed.
- CI ([.github/workflows/ci.yml](../.github/workflows/ci.yml)) runs the tests on
  Linux and macOS (with `-race`), Windows and FreeBSD, type-checks OpenBSD,
  NetBSD and other architectures, lints for Linux, Windows and macOS, runs
  govulncheck, fuzzes each target for 30 s per push (10 min nightly), checks
  every Markdown link and anchor (`go run ./scripts/linkcheck ...`) and checks
  that the agent tooling copies under `.claude`, `.agents` and `.pi` have not
  drifted (`scripts/check-agent-tooling.sh`).
- Tests run in parallel (`t.Parallel`) except those that change process-wide
  state, and timing logic runs in `testing/synctest` bubbles
  ([ADR-0003](adr/0003-toolchain-and-security-checks.md)).
- Lint uses golangci-lint v2 with [.golangci.yml](../.golangci.yml): errcheck,
  govet, ineffassign, staticcheck and unused, with gofmt as the formatter.
- If `govulncheck ./...` cannot load packages after a toolchain bump, use the
  binary-mode fallback from
  [ADR-0003: toolchain and security checks](adr/0003-toolchain-and-security-checks.md):
  `go build -o nook.exe ./cmd/nook` then
  `govulncheck -mode=binary nook.exe`. Do not commit the binary.
- Contributors need golangci-lint v2 and govulncheck built with go1.27.4 or
  later on `PATH`.

## Architecture

The code follows a hexagonal layout
([ADR-0001](adr/0001-hexagonal-layout.md)); [architecture.md](architecture.md)
walks through it and traces a command from `main` to the vault file:

| Package                     | Role |
|-----------------------------|------|
| `internal/domain`           | core: entries and their ids, names, kinds, dates, plaintext secrets (`Secret`) and sealed ones (`Sealed`) |
| `internal/app`              | core: use cases (unlock, add, update, rename, delete, import, master-password change, conflict replay), the `Credential` and `VaultKey` types, and the `VaultStore`, `KeyCache` and `Clock` ports |
| `internal/passgen`          | core: password and passphrase generation from an injected randomness source (the 2048-word list is embedded) |
| `internal/otp`              | core: one-time codes (TOTP, RFC 6238) from a parsed key, for `get --field totp` |
| `internal/adapters/cli`     | driving adapter: the cobra command tree (one file per command), the ports it consumes and exit codes |
| `internal/adapters/cli/render` | how output looks: the plain block, table, JSON and `--field` values scripts parse, and the styled `Pretty` view for a terminal |
| `internal/adapters/cli/terminal` | the raw-mode hidden prompt (implements `cli.Prompter`) and whether stdout gets pretty output |
| `internal/adapters/cli/signals` | termination signals as context cancellation and shell exit codes |
| `internal/adapters/cli/totp` | finds a TOTP secret in an entry's notes and computes the current code with `internal/otp` |
| `internal/adapters/encfile` | driven adapter: the encrypted vault file (implements `app.VaultStore`) |
| `internal/adapters/clipboard` | driven adapter: the system clipboard for `get --copy` (implements `cli.Clipboard`): Win32 on Windows, clipboard tools elsewhere |
| `internal/adapters/agent`   | driven adapter: the unlock agent and its client (implements `cli.Agent`): a named pipe on Windows, a Unix socket on Linux, macOS and FreeBSD, a stub elsewhere |
| `internal/adapters/transfer` | adapter: reads the CSV exports of other password managers for `import` and writes the `export` CSV; bytes and strings only, so every entry still goes through the domain |
| `cmd/nook`              | composition root wiring real resources into the CLI |
| `scripts/`                  | `build-release.sh` (reproducible release builds), `linkcheck` (doc links) and `check-agent-tooling.sh` |

`internal/architecture_test.go` enforces the import rules: it fails if a core
package imports an adapter, `os`, `net`, `math/rand`, `unsafe` or a module
outside the standard library, except `golang.org/x/text/unicode/norm` and
`golang.org/x/text/cases` for matching names
([ADR-0001](adr/0001-hexagonal-layout.md)). Terms are defined in
[CONTEXT.md](../CONTEXT.md).

## Website

`site/` holds the project website: static HTML, CSS and SVG with no build
step.

| Path               | What it is |
|--------------------|------------|
| `site/index.html`  | the landing page |
| `site/brand.html`  | the brand and design system: logo, colours, type, components, voice |
| `site/css/tokens.css` | every colour (light and dark), type size, space and the security tint pattern |
| `site/css/site.css` | shared layout and components |
| `site/js/site.js`  | the theme button and copy buttons |
| `site/img/`        | logo, mark, favicon and the tint tile as SVG files |

- Preview it with `npx -y serve@14.2.4 site -l 4321` and open
  `http://localhost:4321/`; `.claude/launch.json` runs the same server for the
  Claude desktop app's browser pane.
- Pages follow the system light or dark setting, and the header button
  overrides it for the site. Change colours only in `tokens.css`, as a light
  and dark pair.
- Terminal output on the pages comes from running nook; capture it again when
  the output it shows changes.
- The pages workflow ([pages.yml](../.github/workflows/pages.yml)) publishes
  `site/` to GitHub Pages when it changes on `main`. The repository's Pages
  source must be set to GitHub Actions (Settings, Pages).
- The fonts (Schibsted Grotesk and IBM Plex Mono) load from Google Fonts.

## Releasing

1. Make sure `main` is green in CI and the [CHANGELOG](../CHANGELOG.md)
   describes the release; replace its "not yet tagged" with the date.
2. Optionally check reproducibility first: `scripts/build-release.sh v0.1.0
   dist` twice, or on two machines, gives the same `dist/SHA256SUMS`.
3. Tag and push the tag: `git tag -a v0.1.0 -m "nook v0.1.0"`, then
   `git push origin v0.1.0`. The release workflow
   ([release.yml](../.github/workflows/release.yml)) builds twice, refuses to
   publish if the builds differ, and creates the GitHub release with the
   binaries, `SHA256SUMS`, the SBOM and build provenance.
4. Drop "no version has been tagged yet" from the README and
   [install.md](install.md).
