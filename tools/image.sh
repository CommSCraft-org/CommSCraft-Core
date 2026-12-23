#!/bin/sh
# Builds the container image from the committed sources (git archive of HEAD), never from a
# working tree. All Rust dependencies, the CommSCraft client's crates included (git dependency,
# pinned by tag and commit in Cargo.lock), are vendored into the build context beforehand, so
# compiling needs no network and runs --locked (base image packages and cargo-auditable still come
# from their registries). Usage, as root (podman or docker):
#   tools/image.sh [tag]        default tag: commscraft-core:<version>
# The build context goes to a fresh directory under /var/tmp and is removed afterwards.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd -P)
G="git -c safe.directory=*"
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$HERE/Cargo.toml" | head -1)
TAG=${1:-commscraft-core:$VERSION}
ENGINE=${ENGINE:-$(command -v podman || command -v docker)}
# The client commit the server is built against (Cargo.lock: git+…?tag=vX#<commit>).
CLIENT_REVISION=$(sed -n 's/^source = "git+https:\/\/github.com\/CommSCraft-org\/CommSCraft-Connect?tag=[^#]*#\([0-9a-f]*\)"$/\1/p' "$HERE/Cargo.lock" | head -1)
CTX=$(mktemp -d /var/tmp/commscraft-image.XXXXXX)
trap 'rm -rf "$CTX"' EXIT
$G -C "$HERE" archive HEAD | tar -x -C "$CTX"
# Vendor without the developer's .cargo/config.toml (an untracked local [patch] must not leak in).
mkdir -p "$CTX/.cargo"
(cd "$CTX" && CARGO_HOME="$CTX/.cargo-home" cargo vendor --locked --versioned-dirs vendor > .cargo/config.toml)
rm -rf "$CTX/.cargo-home"
"$ENGINE" build -f "$CTX/deploy/container/Containerfile" -t "$TAG" \
  --build-arg VERSION="$VERSION" \
  --build-arg SERVER_REVISION="$($G -C "$HERE" rev-parse HEAD)" \
  --build-arg CLIENT_REVISION="${CLIENT_REVISION:-unknown}" \
  "$CTX"
echo "built $TAG"
