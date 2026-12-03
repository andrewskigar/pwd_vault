# Installing and building save_pwd

How to get a save_pwd binary you can trust, or build one. For what save_pwd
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
gh attestation verify save_pwd_v1.2.3_linux_amd64 --repo andrewskigar/pwd_vault
```

The attestation proves the file was built by this repository's release
workflow from the tagged commit. The builds are also reproducible: from a
clean checkout of the tag, `scripts/build-release.sh v1.2.3 dist` with the
toolchain `go.mod` names gives byte-identical files, so `dist/SHA256SUMS`
matches the published one. Each release also carries a CycloneDX SBOM
(`save_pwd_<version>.cdx.json`).

## Build from source

From a clone of this repository:

```sh
go install ./cmd/save_pwd
```

or build a binary in the current directory:

```sh
go build -o save_pwd ./cmd/save_pwd
```

`go.mod` declares `go 1.27` with `toolchain go1.27.4`; a recent Go downloads
that toolchain automatically. The version string defaults to `dev` and can be
set at build time:

```sh
go build -ldflags "-X main.version=1.0.0" -o save_pwd ./cmd/save_pwd
save_pwd --version
# save_pwd version 1.0.0
```

## Windows

The build needs no C compiler. Name the output `save_pwd.exe`: Windows does
not run a file without the extension.

```powershell
go build -o save_pwd.exe ./cmd/save_pwd
.\save_pwd.exe --version
```

`go install ./cmd/save_pwd` puts `save_pwd.exe` in `%USERPROFILE%\go\bin`
(or `$(go env GOPATH)\bin`); add that folder to `PATH` to run `save_pwd` from
anywhere.

To build for another OS from Windows, set `GOOS` for that one build:

```powershell
$env:GOOS = "linux"; go build -o save_pwd ./cmd/save_pwd; Remove-Item Env:GOOS
```

`.gitignore` excludes `save_pwd` and `save_pwd.exe` at the repository root, so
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
