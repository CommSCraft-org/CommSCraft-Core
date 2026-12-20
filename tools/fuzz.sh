#!/bin/sh
# Short fuzz run of every target (SRV-SR-05) in the image built from tools/fuzz-image
# (nightly + cargo-fuzz). Usage, as root (docker): tools/fuzz.sh OWNER [seconds] [target ...]
# OWNER is the developer account: the sources (the server and, next to it, the client) are
# mounted read-only; corpus, crashes and build output go to ~OWNER/.cache/commscraft-server/fuzz.
set -eu
OWNER=$1
SECS=${2:-60}
[ $# -gt 2 ] && shift 2 || set --
TARGETS=${*:-"core certprov ntlm tlsdsk autodiscover audit presence ldap dlx cluster conf relay edge token"}
HERE=$(cd "$(dirname "$0")/.." && pwd -P)
ROOT=$(dirname "$HERE")
NAME=$(basename "$HERE")
U=$(id -u "$OWNER")
G=$(id -g "$OWNER")
W=$(getent passwd "$OWNER" | cut -d: -f6)/.cache/commscraft-server/fuzz
for t in $TARGETS; do
  mkdir -p "$W/corpus/$t" "$W/artifacts/$t" "$W/cargo"
  chown -R "$U:$G" "$W"
  echo "== $t"
  docker run --rm -u "$U:$G" -e CARGO_HOME=/work/cargo -e HOME=/tmp -e RUSTUP_HOME=/usr/local/rustup \
    -v "$ROOT:/src:ro" -v "$W:/work" -v "$W/artifacts:/src/$NAME/fuzz/artifacts" \
    -w "/src/$NAME" commscraft-server-fuzz \
    sh -c "export PATH=/usr/local/cargo/bin:\$PATH; cargo +nightly fuzz run --fuzz-dir fuzz \
      --target-dir /work/target $t /work/corpus/$t -- -max_total_time=$SECS \
      -artifact_prefix=/work/artifacts/$t/ -rss_limit_mb=2048 2>&1 \
      | grep -E '^(Done|SUMMARY|==[0-9]+==)|panicked|Test unit written|^error' | tail -5"
done
