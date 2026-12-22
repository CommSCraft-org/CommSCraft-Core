#!/bin/sh
# SRV-SR-48: renders the Helm chart and checks its network boundaries (run in CI; needs helm).
#   tools/check-chart.sh [chart directory]
# Fails if the egress policy is missing, lets the pods reach anything by default, or lets media
# into the denied networks.
set -eu
CHART=${1:-$(dirname "$0")/../deploy/helm/commscraft-server}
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
echo "chart network boundaries ok"
