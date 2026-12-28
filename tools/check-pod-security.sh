#!/bin/sh
# SRV-SR-66: renders the Helm chart in its variants and checks every pod against the Pod
# Security Standards' "restricted" profile and what OpenShift's restricted-v2 SCC allows (run in
# CI; needs helm, and kubectl with a cluster for the admission check, which also checks the
# volume kinds).
#   tools/check-pod-security.sh [chart directory]
# Without a reachable cluster only the static checks run; CHECK_CLUSTER=1 makes a missing
# cluster an error. With one, a namespace of its own that warns (and enforces) "restricted" takes
# every rendering's workloads as a server-side dry run: admission only warns about workload
# objects (it refuses bare pods), and a warning fails the check.
set -eu
CHART=${1:-$(dirname "$0")/../deploy/helm/commscraft-core}
fail() { echo "check-pod-security: $*" >&2; exit 1; }
OUT=$(mktemp -d "${TMPDIR:-/var/tmp}/check-pod-security.XXXXXX")
NS=""
cleanup() {
  [ -z "$NS" ] || kubectl delete namespace "$NS" --wait=false >/dev/null 2>&1 || true
  rm -rf "$OUT"
}
trap cleanup EXIT

# The variants: defaults, relay, A/V on the front ends, media nodes of their own, the former
# shared node keys, the OpenShift route; and one with the UID and fsGroup OpenShift assigns.
MEDIA="--set relay.enabled=true --set mediaNodes.enabled=true"
i=0
for v in "" "--set relay.enabled=true" "--set relay.enabled=true --set av.enabled=true" "$MEDIA" \
  "--set cluster.identity=sharedSecret --set cluster.allowSharedKeys=true" "--set route.enabled=true --set route.host=sip.example.test" \
  "$MEDIA --set podSecurityContext.runAsUser=1000680000 --set podSecurityContext.fsGroup=1000680000"; do
  i=$((i + 1))
  # shellcheck disable=SC2086
  helm template t "$CHART" $v > "$OUT/v$i.yaml" || fail "variant $i does not render: $v"
done

# Static: the check without a cluster, and what admission does not look at (a read-only root,
# the service account token, no capability added at all, no sysctls or SELinux options). Keys
# in block or flow style ("{name: sip, hostPort: 5061}").
for f in "$OUT"/v*.yaml; do
  n=$(basename "$f")
  for bad in 'hostNetwork: true' 'hostPID: true' 'hostIPC: true' 'privileged: true' \
    'hostPath:' 'hostPort:' 'procMount:' 'sysctls:' 'add:' 'allowPrivilegeEscalation: true' \
    'readOnlyRootFilesystem: false' 'runAsNonRoot: false' 'runAsUser: 0$' 'seLinuxOptions:' \
    'hostProcess:' 'appArmorProfile:'; do
    grep -qE "(^ *|[{,] *)$bad" "$f" && fail "$n: $bad"
  done
  pods=$(grep -cE '^kind: (StatefulSet|Deployment|DaemonSet|Job|CronJob|Pod)$' "$f")
  [ "$(grep -c 'runAsNonRoot: true' "$f")" -eq "$pods" ] || fail "$n: a pod without runAsNonRoot"
  [ "$(grep -c 'type: RuntimeDefault' "$f")" -eq "$pods" ] || fail "$n: a pod without the runtime's seccomp profile"
  [ "$(grep -c 'automountServiceAccountToken: false' "$f")" -eq "$pods" ] || fail "$n: a pod with a service account token"
  # One image line per container.
  ctrs=$(grep -cE '^ *image: ' "$f")
  [ "$(grep -c 'allowPrivilegeEscalation: false' "$f")" -eq "$ctrs" ] || fail "$n: privilege escalation not off"
  [ "$(grep -c 'drop: \[ALL\]' "$f")" -eq "$ctrs" ] || fail "$n: a container keeps capabilities"
  [ "$(grep -c 'readOnlyRootFilesystem: true' "$f")" -eq "$ctrs" ] || fail "$n: a writable root file system"
done
# The defaults name no UID, GID or fsGroup: OpenShift assigns them from the namespace's range
# (a fixed one outside it is refused there).
grep -qE '(^ *|[{,] *)(runAsUser|runAsGroup|fsGroup|supplementalGroups):' "$OUT"/v[1-6].yaml \
  && fail "the defaults fix a UID or group"

# Admission: a namespace of its own with the restricted profile warned and enforced.
if ! kubectl version >/dev/null 2>&1; then
  [ "${CHECK_CLUSTER:-0}" = 1 ] && fail "no cluster reachable"
  echo "pod security static checks ok ($i variants; no cluster: admission check skipped)"
  exit 0
fi
NS=pod-security-check-$$
kubectl create namespace "$NS" >/dev/null
kubectl label namespace "$NS" pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/warn=restricted >/dev/null
for f in "$OUT"/v*.yaml; do
  n=$(basename "$f")
  # Only what carries pods (the other kinds would claim node ports or need their CRDs).
  awk 'BEGIN{RS="\n---\n"; ORS="\n---\n"} /\nkind: (StatefulSet|Deployment|DaemonSet|Job|CronJob|Pod)\n/ {print}' \
    "$f" > "$f.pods"
  if ! kubectl apply --dry-run=server -n "$NS" -f "$f.pods" > "$f.out" 2>&1; then
    cat "$f.out" >&2; fail "$n: refused"
  fi
  if grep -qi 'warning' "$f.out"; then
    cat "$f.out" >&2; fail "$n: pod security warning"
  fi
  grep -q '^statefulset.apps/' "$f.out" || fail "$n: no StatefulSet checked"
done
echo "pod security ok (restricted, $i variants, admission dry run)"
