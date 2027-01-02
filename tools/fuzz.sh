#!/bin/sh
# Short fuzz run of every target (SRV-SR-05) in the image built from tools/fuzz-image
# (nightly + cargo-fuzz). Usage, as root (docker): tools/fuzz.sh OWNER [seconds] [target ...]
# OWNER is the developer account: the sources (the server and, next to it, the client) are
# mounted read-only; corpus, crashes and build output go to ~OWNER/.cache/commscraft-core/fuzz.
set -eu
OWNER=$1
SECS=${2:-60}
if [ $# -gt 2 ]; then shift 2; else set --; fi
TARGETS=${*:-"core certprov ntlm tlsdsk autodiscover audit presence ldap dlx cluster conf relay edge token qoe e2ee"}
HERE=$(cd "$(dirname "$0")/.." && pwd -P)
ROOT=$(dirname "$HERE")
NAME=$(basename "$HERE")
U=$(id -u "$OWNER")
G=$(id -g "$OWNER")
W=$(getent passwd "$OWNER" | cut -d: -f6)/.cache/commscraft-core/fuzz
FAILED=""
for t in $TARGETS; do
  mkdir -p "$W/corpus/$t" "$W/artifacts/$t" "$W/cargo"
  chown -R "$U:$G" "$W"
  echo "== $t"
  # The run's own status counts (a build error or a finding), not the filter's.
  docker run --rm -u "$U:$G" -e CARGO_HOME=/work/cargo -e HOME=/tmp -e RUSTUP_HOME=/usr/local/rustup \
    -v "$ROOT:/src:ro" -v "$W:/work" -v "$W/artifacts:/src/$NAME/fuzz/artifacts" \
    -w "/src/$NAME" commscraft-core-fuzz \
    sh -c "export PATH=/usr/local/cargo/bin:\$PATH; cargo +nightly fuzz run --fuzz-dir fuzz \
      --target-dir /work/target $t /work/corpus/$t -- -max_total_time=$SECS \
      -artifact_prefix=/work/artifacts/$t/ -rss_limit_mb=2048 > /work/last-$t.log 2>&1; rc=\$?; \
      grep -E '^(Done|SUMMARY|==[0-9]+==)|panicked|Test unit written|^error' /work/last-$t.log \
      | tail -5; exit \$rc" || FAILED="$FAILED $t"
done
if [ -n "$FAILED" ]; then
  echo "fuzz failed:$FAILED (logs in $W/last-<target>.log)" >&2
  exit 1
fi
