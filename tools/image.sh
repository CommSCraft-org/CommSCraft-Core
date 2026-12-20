#!/bin/sh
# Builds the container image from the committed sources (git archive of HEAD of the server and
# of the client next to it), never from working trees. Usage, as root (docker or podman):
#   tools/image.sh [tag]        default tag: commscraft-server:<version>
# The build context goes to a fresh directory under /var/tmp and is removed afterwards.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd -P)
CLIENT=$(dirname "$HERE")/CommSCraft/CommSCraft_GITHUB
G="git -c safe.directory=*"
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$HERE/Cargo.toml" | head -1)
TAG=${1:-commscraft-server:$VERSION}
ENGINE=$(command -v podman || command -v docker)
CTX=$(mktemp -d /var/tmp/commscraft-image.XXXXXX)
trap 'rm -rf "$CTX"' EXIT
mkdir -p "$CTX/CommsCraft-Server" "$CTX/CommSCraft/CommSCraft_GITHUB"
$G -C "$HERE" archive HEAD | tar -x -C "$CTX/CommsCraft-Server"
$G -C "$CLIENT" archive HEAD | tar -x -C "$CTX/CommSCraft/CommSCraft_GITHUB"
"$ENGINE" build -f "$HERE/deploy/container/Containerfile" -t "$TAG" \
  --build-arg VERSION="$VERSION" \
  --build-arg SERVER_REVISION="$($G -C "$HERE" rev-parse HEAD)" \
  --build-arg CLIENT_REVISION="$($G -C "$CLIENT" rev-parse HEAD)" \
  "$CTX"
echo "built $TAG"
