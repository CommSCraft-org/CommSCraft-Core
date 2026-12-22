#!/bin/bash
# Deployment test for the node identities of a Helm release (SRV-SR-37), read-only.
# usage: tools/check-k8s-identity.sh NAMESPACE RELEASE-NAME [CLUSTER-TLS-SECRET]
# Needs kubectl (current context) and openssl. Checks for every pod of the StatefulSet:
#   - its cluster-tls volume is a cert-manager CSI volume naming the pod itself (${POD_NAME});
#   - no volume of the pod is the shared Secret with every node's key;
#   - the certificate requests of the namespace name one pod each, and every pod has one.
# Exit status 0: isolated; 1: a check failed.
set -u
NS=$1 STS=$2 SHARED=${3:-commscraft-cluster-tls}
FAIL=0
fail() { echo "FAIL: $*"; FAIL=1; }
PODS=$(kubectl -n "$NS" get pods -l "app.kubernetes.io/instance=$STS" -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
[ -n "$PODS" ] || { echo "FAIL: no pods"; exit 1; }
for P in $PODS; do
  DRIVER=$(kubectl -n "$NS" get pod "$P" -o jsonpath='{.spec.volumes[?(@.name=="cluster-tls")].csi.driver}')
  NAMES=$(kubectl -n "$NS" get pod "$P" -o jsonpath='{.spec.volumes[?(@.name=="cluster-tls")].csi.volumeAttributes.csi\.cert-manager\.io/dns-names}')
  SECRETS=$(kubectl -n "$NS" get pod "$P" -o jsonpath='{range .spec.volumes[*]}{.secret.secretName}{" "}{end}')
  [ "$DRIVER" = "csi.cert-manager.io" ] || fail "$P: cluster-tls is not a cert-manager CSI volume"
  [ "$NAMES" = '${POD_NAME}' ] || fail "$P: the CSI volume names $NAMES, not the pod"
  case " $SECRETS " in *" $SHARED "*) fail "$P: mounts the shared Secret $SHARED";; esac
done
# Which pod every certificate request names (DNS names of the CSR).
SEEN=""
for R in $(kubectl -n "$NS" get certificaterequests -o jsonpath='{range .items[*]}{.spec.request}{"\n"}{end}'); do
  SANS=$(echo "$R" | base64 -d | openssl req -noout -text 2>/dev/null | grep -o 'DNS:[^,]*' | sed 's/DNS://' | tr '\n' ' ')
  N=$(echo $SANS | wc -w)
  [ "$N" -eq 1 ] || fail "a certificate request names $N names: $SANS"
  SEEN="$SEEN $SANS"
done
for P in $PODS; do
  case " $SEEN " in *" $P "*) ;; *) fail "$P: no certificate request names it";; esac
done
[ $FAIL -eq 0 ] && echo "OK: $(echo $PODS | wc -w) pods, each with a key and certificate of its own"
exit $FAIL
