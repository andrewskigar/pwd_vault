# AGENTS.md

nook is a command-line password vault in Go: one encrypted file, a master
password, an optional key file, and a background agent that keeps the vault
unlocked for a while. Not released yet; there is one vault format, version 1.

## Where to look

- Domain terms (vault key, credential, sealed, replay, pinning…):
  [CONTEXT.md](CONTEXT.md). Use these words in code, tests and docs.
- Behaviour a user sees (every flag, message, exit code):
  [docs/commands.md](docs/commands.md).
- Security model and accepted limitations: [SECURITY.md](SECURITY.md).
- Why the code is shaped the way it is: [docs/adr/](docs/adr/), one ADR per
  decision (format and crypto 0002, agent 0005, per-entry sealing 0006).
- Package layout and the CI picture: [docs/development.md](docs/development.md).
- How a command flows from `main` through the core to the vault file:
  [docs/architecture.md](docs/architecture.md).

## Verify before you call work done

Run all of these; a change is done when every one is green:

```sh
gofmt -l $(git ls-files '*.go')          # prints nothing
go vet ./...
for os in linux darwin freebsd openbsd windows; do GOOS=$os go vet ./... || echo "FAIL $os"; done
golangci-lint run ./...                   # also with GOOS=windows and GOOS=darwin
go test ./...
go run ./scripts/linkcheck README.md SECURITY.md CONTEXT.md CHANGELOG.md AGENTS.md docs/*.md docs/adr/*.md
```

- Much code is build-tagged per OS (`*_windows.go`, `*_unix.go`,
  `*_other.go`); the cross-OS vet loop is the only local check that the
  other platforms still compile.
- `-race` needs cgo. On Windows run the suite in Docker instead:
  `docker run --rm -v "<repo>:/src:ro" -v "<GOMODCACHE>:/go/pkg/mod:ro" -e GOFLAGS=-mod=mod -e GOPROXY=off golang:1.27 sh -c 'cp -r /src /tmp/s && cd /tmp/s && go test -race ./...'`.
- Golden files (`internal/adapters/cli/testdata/*.golden`) are rewritten with
  `go test ./internal/adapters/cli -run <Test> -update`; review the diff.
- Prove a new test is _red_ on the bug it guards: break the code, watch the
  test fail, restore the code.

## Rules of the codebase

- **Core stays pure.** `internal/domain`, `internal/app`, `internal/passgen`
  and `internal/otp` import no adapter, no `os`, `net`, `math/rand` or
  `unsafe`; `internal/architecture_test.go` enforces it. I/O goes through a
  port (`app.VaultStore`, `app.KeyCache`, `app.Clock`, or a `cli.Deps` field).
- **Secrets are bytes you wipe.** Passwords, notes, the master password, the
  key-file digest and the vault key live in `domain.Secret`,
  `app.MasterPassword` and `app.VaultKey` buffers, wiped with `defer
  x.Wipe()`. A secret becomes a Go string only where an interface demands it
  (JSON, clipboard, CSV, argv); adding such a place means adding it to
  SECURITY.md's Limitations.
- **Open only what you print.** A command reveals exactly the secrets it
  prints, copies or compares (ADR-0006).
  `TestCommandsOpenOnlyTheSecretsTheyPrint` pins this; add every new command
  or mode to it.
- **Plain output is a contract.** Piped output, `--json` and `--field` are
  what scripts parse, pinned by goldens. All formatting lives in
  `internal/adapters/cli/render`; styling only in its `Pretty` view, chosen
  by `Deps.Pretty`.
- **Uniform unlock error.** A wrong password, a wrong key file, a stale key
  and a tampered file all return `app.ErrUnlock`; keep new failure paths
  from becoming an oracle.
- **The vault format is frozen.** Changing the header, the payload, a KDF or
  HKDF label or an associated-data marker makes every existing vault
  unreadable: write an ADR first, and once released, bump the format version.
- **Docs move with behaviour.** A user-visible change updates
  docs/commands.md (flag table, messages quoted exactly as the binary prints
  them, exit-code table), SECURITY.md when it touches the security model,
  CONTEXT.md for a new term, an ADR for a decision, and CHANGELOG.md. Run
  the binary to capture example output; placeholders such as
  `<16 random characters>` stand for random values.
- **Tests:** behaviour-first, named as sentences, `t.Parallel()` unless they
  change process-wide state; timing logic runs in `testing/synctest`.
- **Commits:** a conventional prefix (`feat`, `fix`, `docs`, `refactor`,
  `test`, `build`) and a body that says why.

## Gotchas

- `internal/passgen/words.txt` is embedded; `.gitattributes` keeps it LF so
  release builds stay byte-identical across OSes.
- Agent tests pass `ServerConfig.LockMemory`: hundreds of servers in one
  test process would exhaust Windows' locked-page quota.
- Docs contain non-ASCII text (ß, é, —, •, ─). Edit them with UTF-8-aware
  tools; a byte-oriented rewrite double-encodes them silently.
- The AI Software Factory tooling exists in three synced copies (`.claude/`,
  `.agents/`, `.pi/`); edit the skill's copy and keep
  `scripts/check-agent-tooling.sh` green, or CI fails.
