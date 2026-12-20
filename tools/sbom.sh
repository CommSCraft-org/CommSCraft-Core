#!/bin/sh
# CycloneDX 1.6 SBOM of the server program (SRV-SR-15) from Cargo.lock, in the image built from
# tools/fuzz-image. Usage, as root (docker): tools/sbom.sh OWNER [output file]
# Default output: dist/commscraft-server.cdx.json (not committed; ships with the package).
set -eu
OWNER=$1
HERE=$(cd "$(dirname "$0")/.." && pwd -P)
ROOT=$(dirname "$HERE")
NAME=$(basename "$HERE")
OUT=${2:-$HERE/dist/commscraft-server.cdx.json}
U=$(id -u "$OWNER")
G=$(id -g "$OWNER")
W=$(getent passwd "$OWNER" | cut -d: -f6)/.cache/commscraft-server/sbom
mkdir -p "$W" "$(dirname "$OUT")"
chown "$U:$G" "$W" "$(dirname "$OUT")"
# The client next to the server is read-only; the server is writable because cargo-cyclonedx
# writes an sbom.json next to every workspace member's manifest. Only the program's is kept.
docker run --rm -u "$U:$G" -e CARGO_HOME=/work/cargo -e HOME=/tmp -e RUSTUP_HOME=/usr/local/rustup \
  -v "$ROOT:/src:ro" -v "$HERE:/src/$NAME" -v "$W:/work" \
  -w "/src/$NAME" commscraft-server-fuzz \
  sh -c "export PATH=/usr/local/cargo/bin:\$PATH; cargo cyclonedx --manifest-path apps/commscraft-server/Cargo.toml \
    --format json --spec-version 1.6 --target x86_64-unknown-linux-gnu --override-filename sbom"
mv "$HERE/apps/commscraft-server/sbom.json" "$OUT"
for f in "$HERE"/apps/*/sbom.json "$HERE"/crates/*/sbom.json; do
  [ -f "$f" ] && rm -f "$f"
done
chown "$U:$G" "$OUT"
echo "$OUT"
