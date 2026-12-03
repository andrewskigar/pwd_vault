# Installing and building nook

How to get a nook binary you can trust, or build one. For what nook
does, see the [README](../README.md).

## Contents

- [Release binaries](#release-binaries)
- [Build from source](#build-from-source)
- [Windows](#windows)
- [Reproducible release builds](#reproducible-release-builds)

## Release binaries

Each tagged version gets release binaries for Linux, macOS, Windows and
FreeBSD (amd64 and arm64) on the GitHub releases page, built by the release
workflow ([release.yml](../.github/workflows/release.yml)); no version has been
tagged yet. Before you trust a binary with your passwords, check it:

```sh
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify nook_v1.2.3_linux_amd64 --repo andrewskigar/pwd_vault
```

The attestation proves the file was built by this repository's release
workflow from the tagged commit. The builds are also reproducible: from a
clean checkout of the tag, `scripts/build-release.sh v1.2.3 dist` with the
toolchain `go.mod` names gives byte-identical files, so `dist/SHA256SUMS`
matches the published one. Each release also carries a CycloneDX SBOM
(`nook_<version>.cdx.json`).

## Build from source

From a clone of this repository:

```sh
go install ./cmd/nook
```

or build a binary in the current directory:

```sh
go build -o nook ./cmd/nook
```

`go.mod` declares `go 1.27` with `toolchain go1.27.4`; a recent Go downloads
that toolchain automatically. The version string defaults to `dev` and can be
set at build time:

```sh
go build -ldflags "-X main.version=1.0.0" -o nook ./cmd/nook
nook --version
# nook version 1.0.0
```

## Windows

The build needs no C compiler. Name the output `nook.exe`: Windows does
not run a file without the extension.

```powershell
go build -o nook.exe ./cmd/nook
.\nook.exe --version
```

`go install ./cmd/nook` puts `nook.exe` in `%USERPROFILE%\go\bin`
(or `$(go env GOPATH)\bin`); add that folder to `PATH` to run `nook` from
anywhere.

To build for another OS from Windows, set `GOOS` for that one build:

```powershell
$env:GOOS = "linux"; go build -o nook ./cmd/nook; Remove-Item Env:GOOS
```

`.gitignore` excludes `nook` and `nook.exe` at the repository root, so
a local build is never committed.

## Reproducible release builds

To build exactly what a release ships, for every platform, from a clean
checkout (in Git Bash or another POSIX shell on Windows):

```sh
scripts/build-release.sh v1.0.0 dist
```

It builds with `CGO_ENABLED=0`, `-trimpath` and an empty build id and keeps
debug info, so `govulncheck -mode=binary` can still analyse the files
([ADR-0003](adr/0003-toolchain-and-security-checks.md)). Two builds of the same
tag with the toolchain `go.mod` names give byte-identical files and the same
`dist/SHA256SUMS`.
