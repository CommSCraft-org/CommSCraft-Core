#!/bin/sh
# SRV-SR-48: renders the Helm chart and checks its network boundaries (run in CI; needs helm).
#   tools/check-chart.sh [chart directory]
# Fails if the egress policy is missing, lets the pods reach anything by default, or lets media
# into the denied networks; media nodes get their own, narrower policies.
set -eu
CHART=${1:-$(dirname "$0")/../deploy/helm/commscraft-core}
fail() { echo "check-chart: $*" >&2; exit 1; }
# The documents of one kind and name from a rendering.
doc() { awk -v want="name: $2" 'BEGIN{RS="\n---\n"} index($0, "kind: " k) && index($0, want) {print}' k="$1"; }

helm lint "$CHART" >/dev/null || fail "helm lint"

# Defaults: ingress only on the published ports, cluster port only between the pods; egress only
# to DNS and the pods.
OUT=${TMPDIR:-/var/tmp}/check-chart.$$
mkdir -p "$OUT"
trap 'rm -rf "$OUT"' EXIT
helm template t "$CHART" > "$OUT/default.yaml"
E=$(doc NetworkPolicy t-egress < "$OUT/default.yaml")
[ -n "$E" ] || fail "no egress policy by default"
echo "$E" | grep -q 'policyTypes: \[Egress\]' || fail "egress policy without policyTypes Egress"
echo "$E" | grep -q 'k8s-app: kube-dns' || fail "no DNS rule"
echo "$E" | grep -q 'port: 5070, protocol: TCP' || fail "no cluster rule"
echo "$E" | grep -q 'ipBlock' && fail "the default egress policy names networks"
[ "$(echo "$E" | grep -c '^    - ')" -eq 2 ] || fail "the default egress policy has other rules than DNS and the cluster"
I=$(doc NetworkPolicy t-cluster < "$OUT/default.yaml")
echo "$I" | grep -q 'policyTypes: \[Ingress\]' || fail "no ingress policy"

# Relay on: UDP to clients, never into the denied networks (IPv4 and IPv6 apart).
helm template t "$CHART" --set relay.enabled=true \
  --set-json 'relay.deny=["10.42.0.0/16","fd00:cc::/64"]' > "$OUT/relay.yaml"
R=$(doc NetworkPolicy t-egress < "$OUT/relay.yaml")
echo "$R" | grep -q 'cidr: 0.0.0.0/0' || fail "relay: no media rule"
for n in 10.42.0.0/16 169.254.0.0/16 fd00:cc::/64; do
  echo "$R" | grep -qF -- "- \"$n\"" || fail "relay: $n not excluded"
done
echo "$R" | awk '/cidr: 0.0.0.0\/0/,/cidr: ::\/0/' | grep -q 'fd00:cc' && fail "relay: IPv6 network in the IPv4 exceptions"
echo "$R" | grep -q '{protocol: UDP}' || fail "relay: media rule not limited to UDP"

# Operator rules are added as given; switching egress off removes the policy.
helm template t "$CHART" --set-json \
  'networkPolicy.egress.to=[{"to":[{"ipBlock":{"cidr":"192.0.2.10/32"}}],"ports":[{"port":5432,"protocol":"TCP"}]}]' \
  > "$OUT/extra.yaml"
doc NetworkPolicy t-egress < "$OUT/extra.yaml" | grep -q 'cidr: 192.0.2.10/32' || fail "operator rule missing"
helm template t "$CHART" --set networkPolicy.egress.enabled=false > "$OUT/off.yaml"
[ -z "$(doc NetworkPolicy t-egress < "$OUT/off.yaml")" ] || fail "egress policy despite enabled=false"
# Media nodes (SRV-SR-56): their own policies – in only the cluster port from the front ends,
# the relay addresses and the health probes; out only DNS and media; the front ends may reach
# them.
MEDIA="--set relay.enabled=true --set mediaNodes.enabled=true"
# shellcheck disable=SC2086
helm template t "$CHART" $MEDIA --set cluster.heartbeat=3 > "$OUT/media.yaml"
MI=$(doc NetworkPolicy t-media-ingress < "$OUT/media.yaml")
[ -n "$MI" ] || fail "media: no ingress policy"
echo "$MI" | grep -q '^              app.kubernetes.io/name: commscraft-core$' || fail "media: cluster port not limited to the front ends"
echo "$MI" | grep -qE 'port: (5061|8443),' && fail "media: SIP or web open on a media node"
echo "$MI" | grep -q 'port: 31001, endPort: 31099, protocol: UDP' || fail "media: relay addresses of node 0 missing"
echo "$MI" | grep -q 'port: 31101, endPort: 31199, protocol: UDP' || fail "media: relay addresses of node 1 missing"
# The media relays' TURN ports stay unpublished (the server binds them to loopback too).
echo "$MI" | grep -qE 'port: 31(0|1)00,' && fail "media: TURN port open"
doc Service t-media-relay-0 < "$OUT/media.yaml" | grep -q 'port: 31000,' && fail "media: TURN port published"
ME=$(doc NetworkPolicy t-media-egress < "$OUT/media.yaml")
[ -n "$ME" ] || fail "media: no egress policy"
echo "$ME" | grep -q 'port: 5070' && fail "media: a media node may open cluster links"
[ "$(echo "$ME" | grep -c '^    - ')" -eq 2 ] || fail "media: egress other than DNS and media"
echo "$ME" | grep -qF -- '- "10.42.0.0/16"' || fail "media: denied network not excluded"
doc NetworkPolicy t-egress < "$OUT/media.yaml" | grep -q '^              app.kubernetes.io/name: commscraft-core-media$' \
  || fail "media: front ends cannot reach the media nodes"
doc StatefulSet t-media < "$OUT/media.yaml" | grep -qE 'kerberos|sip-tls' && fail "media: keytab or SIP key on a media node"
MC=$(doc ConfigMap t-media-config < "$OUT/media.yaml")
echo "$MC" | grep -q 'heartbeat = 3' || fail "media: heartbeat not the front ends'"
echo "$MC" | grep -q 'fqdn = "sip.example.org"' || fail "media: [server] not taken from config"
# Each StatefulSet restarts only for its own configuration.
sums() { awk '/^kind: StatefulSet/{k=1} k&&/^  name:/{n=$2} /checksum\/config/{print n, $2; k=0}'; }
BASE=$(sums < "$OUT/media.yaml")
# shellcheck disable=SC2086
FE=$(helm template t "$CHART" $MEDIA --set cluster.heartbeat=3 --set cluster.handOverPerSecond=7 | sums)
# shellcheck disable=SC2086
MN=$(helm template t "$CHART" $MEDIA --set cluster.heartbeat=3 --set mediaNodes.maxLegs=30 | sums)
[ "$(echo "$BASE" | grep t-media)" = "$(echo "$MN" | grep t-media)" ] && fail "media: its own change does not restart it"
[ "$(echo "$BASE" | grep -v t-media)" = "$(echo "$MN" | grep -v t-media)" ] || fail "media: a media change restarts the front ends"
[ "$(echo "$BASE" | grep t-media)" = "$(echo "$FE" | grep t-media)" ] || fail "media: a front-end change restarts the media nodes"
[ "$(echo "$BASE" | grep -v t-media)" = "$(echo "$FE" | grep -v t-media)" ] && fail "front ends: their own change does not restart them"
# Combinations the chart refuses.
for bad in "--set relay.enabled=false" "--set av.enabled=true" \
  "--set cluster.identity=sharedSecret --set cluster.allowSharedKeys=true" \
  "--set mediaNodes.replicas=30" "--set mediaNodes.nodePortBase=30200" \
  "--set relay.portsPerNode=10 --set mediaNodes.maxLegs=5 --set mediaNodes.replicas=62"; do
  # shellcheck disable=SC2086
  helm template t "$CHART" $MEDIA $bad > /dev/null 2>&1 && fail "accepted: $bad"
done
echo "chart network boundaries ok"
