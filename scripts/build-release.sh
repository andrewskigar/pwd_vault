#!/bin/sh
# Builds the release binaries and their SHA256SUMS, reproducibly: the same
# commit, version and Go toolchain (go.mod's toolchain line) give
# byte-identical files on any machine and in any checkout directory. The
# release workflow builds twice and refuses to publish if the two differ, and
# anyone can rerun this script to check a published release.
#
#   scripts/build-release.sh <version> [outdir]
#
# What makes it reproducible:
#   CGO_ENABLED=0  no host C toolchain in the output
#   -trimpath      no checkout or module-cache paths in the output
#   -buildid=      no build ID derived from the build environment
#   -buildvcs      the commit and its time are embedded from git, not the clock
# Debug info and symbols are kept, so govulncheck -mode=binary (ADR-0003) can
# still analyse a release binary.
set -eu

version=${1:?usage: scripts/build-release.sh <version> [outdir]}
out=${2:-dist}

case $version in
v[0-9]*) ;;
*) echo "version must look like v1.2.3, got: $version" >&2; exit 2 ;;
esac

# Uncommitted changes would ship code no commit describes (and embed
# vcs.modified=true), so a release must come from a clean checkout.
if [ -n "$(git status --porcelain)" ] && [ "${ALLOW_DIRTY:-}" != 1 ]; then
	echo "the working tree has uncommitted changes; commit them or set ALLOW_DIRTY=1 for a local test build" >&2
	exit 1
fi

targets="linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64"

mkdir -p "$out"
for target in $targets; do
	goos=${target%/*}
	goarch=${target#*/}
	ext=
	[ "$goos" = windows ] && ext=.exe
	name="save_pwd_${version}_${goos}_${goarch}${ext}"
	CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch go build \
		-trimpath -buildvcs=true \
		-ldflags "-buildid= -X main.version=${version}" \
		-o "$out/$name" ./cmd/save_pwd
	echo "built $out/$name"
done

(cd "$out" && sha256sum save_pwd_"${version}"_* > SHA256SUMS)
echo "wrote $out/SHA256SUMS"
