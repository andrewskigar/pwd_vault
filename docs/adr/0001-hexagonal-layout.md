# ADR 0001: Hexagonal layout enforced by a test

Status: accepted

## Context
The tool handles secrets, so the business rules should be testable without a terminal or filesystem, and storage should be swappable.

## Decision
A pure core (`internal/domain`, `internal/app`, `internal/passgen`, and later `internal/otp`) owns the ports (`VaultStore`, `Clock`). The cobra CLI and the encrypted-file store are adapters that depend inward. `main` is the only package that knows both adapters. `internal/architecture_test.go` fails if a core package imports an adapter, a third-party module, `os`, `net`, `math/rand` or `unsafe`.

## Consequences
Use cases are tested against an in-memory store; the CLI is tested in-process with golden files. New I/O must go through a port.

## Amendment (2026-11-29): Unicode tables in the core
Entry names match by Unicode's canonical caseless match (NFD, full case folding, NFC), so `café` composed and decomposed, or `Straße` and `STRASSE`, are one entry; `strings.ToLower` alone missed both. The standard library has no normalization tables, so the core may import exactly two packages from outside it: `golang.org/x/text/unicode/norm` and `golang.org/x/text/cases`. They are pure functions over Unicode data with no I/O or state, maintained by the Go team, and `x/crypto` already required the module. The architecture test allows only these two (`allowedThirdParty`); every other non-stdlib import is still a failure.
