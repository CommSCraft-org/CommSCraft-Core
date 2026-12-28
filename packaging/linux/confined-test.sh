#!/bin/sh
# The confinement test of a CommSCraft Core package (SRV-SR-63), run as root on a booted system
# whose kernel enforces SELinux or AppArmor (a virtual machine, a runner): `confined-test.sh
# PACKAGE [LOADGEN]`. Installs the package with the system's package manager (which may update
# what it requires, e.g. a newer SELinux policy), starts the
# service with a throwaway test configuration (its own CA, SQLite, NTLM test mode for three
# load users, documentation names only), and checks:
#   - the framework enforces and the service runs in the package's domain or profile;
#   - the service gets ready, and with LOADGEN three endpoints sign in, watch presence and
#     exchange IMs through it (the store written under the confinement), also after a restart;
#   - no denial of the server was logged while it worked;
#   - and the confinement holds: run in the domain or profile, the program cannot read
#     /etc/shadow, which root may read without it.
set -eu

P=$(realpath "$1")
LOADGEN=${2:+$(realpath "$2")}
fail() { echo "FAIL: $*" >&2; exit 1; }

if [ -r /sys/fs/selinux/enforce ]; then
    MAC=selinux
    [ "$(cat /sys/fs/selinux/enforce)" = 1 ] || fail "SELinux does not enforce"
    LABEL=system_u:system_r:commscraft_core_t:s0
elif [ -r /sys/kernel/security/apparmor/profiles ]; then
    MAC=apparmor
    LABEL="commscraft-core (enforce)"
else
    fail "neither SELinux nor AppArmor on this system"
fi

# denials: what the kernel or the audit daemon logged about the server since the mark.
mark() {
    MARK_TIME=$(date +%s)
    MARK_AUDIT=$(wc -l < /var/log/audit/audit.log 2>/dev/null || echo 0)
}
denials() {
    {
        journalctl -k -q --no-pager --since "@$MARK_TIME" 2>/dev/null || :
        if [ -r /var/log/audit/audit.log ]; then tail -n "+$((MARK_AUDIT + 1))" /var/log/audit/audit.log; fi
    } | grep -E 'avc: +denied|apparmor="DENIED"' | grep commscraft || :
}

case "$P" in
*.deb) apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$P" ;;
*.rpm) dnf -y -q install "$P" ;;
*) fail "not a package: $P" ;;
esac
# ktutil for the test keytab.
command -v ktutil >/dev/null || case "$P" in
*.deb) DEBIAN_FRONTEND=noninteractive apt-get install -y -q krb5-user ;;
*.rpm) dnf -y -q install krb5-workstation ;;
esac
mark

# A throwaway test PKI, keytab and configuration (documentation names, loopback only). The
# server always accepts Kerberos: its keytab holds a random key, its realm comes from a
# krb5.conf of the test (a drop-in of the unit names it until the next boot).
E=/etc/commscraft-core
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 2 -subj /CN=Test-CA \
    -keyout "$T/ca.key" -out "$T/ca.pem" -addext basicConstraints=critical,CA:TRUE \
    -addext keyUsage=critical,keyCertSign 2>/dev/null
mkdir -p "$E/tls"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj /CN=core.example.test \
    -keyout "$E/tls/server.key" -out "$T/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:core.example.test\nextendedKeyUsage=serverAuth\n' > "$T/ext"
openssl x509 -req -in "$T/server.csr" -CA "$T/ca.pem" -CAkey "$T/ca.key" -CAcreateserial -days 2 \
    -extfile "$T/ext" -out "$E/tls/server.pem" 2>/dev/null
head -c 18 /dev/urandom | base64 > "$E/load.pw"
printf 'addent -password -p sip/core.example.test@EXAMPLE.TEST -k 1 -e aes256-cts-hmac-sha384-192\n%s\nwkt %s\nq\n' \
    "$(head -c 24 /dev/urandom | base64)" "$E/server.keytab" | ktutil > /dev/null
printf '[libdefaults]\ndefault_realm = EXAMPLE.TEST\npermitted_enctypes = aes256-cts-hmac-sha384-192\n' > "$E/krb5.conf"
mkdir -p /run/systemd/system/commscraft-core.service.d
printf '[Service]\nEnvironment=KRB5_CONFIG=%s/krb5.conf\n' "$E" > /run/systemd/system/commscraft-core.service.d/test.conf
systemctl daemon-reload
cp "$E/load.pw" "$T/load.pw"
{
    printf '[server]\nfqdn = "core.example.test"\nlisten = "127.0.0.1:5061"\n'
    printf 'certificate = "%s/tls/server.pem"\nprivate_key = "%s/tls/server.key"\n' "$E" "$E"
    printf 'domains = ["example.test"]\n\n[store]\nsqlite = "/var/lib/commscraft-core/store.db"\n\n'
    printf '[health]\nlisten = "127.0.0.1:8444"\n\n'
    printf '[ntlm_test_mode]\ninsecure = true\nnetbios_domain = "EXAMPLE"\n'
    for i in 1 2 3; do
        printf '[[ntlm_test_mode.users]]\nuser = "load0000%s"\npassword_file = "%s/load.pw"\n' "$i" "$E"
        printf 'principal = "load0000%s@EXAMPLE.TEST"\n' "$i"
    done
    for i in 1 2 3; do
        printf '[[users]]\nprincipal = "load0000%s@EXAMPLE.TEST"\nsip = "sip:load0000%s@example.test"\n' "$i" "$i"
    done
} > "$E/config.toml"
chown -R commscraft:commscraft "$E/tls" "$E/load.pw" "$E/server.keytab"
chmod 0600 "$E/tls/server.key" "$E/load.pw" "$E/server.keytab"
chmod 0644 "$E/krb5.conf"
chmod 0640 "$E/config.toml"
chgrp commscraft "$E/config.toml"
[ "$MAC" != selinux ] || restorecon -R "$E"

# ready: the service answers its readiness probe within 30 s.
ready() {
    i=0
    until curl -sfk https://127.0.0.1:8444/readyz >/dev/null 2>&1; do
        i=$((i + 1))
        [ "$i" -le 30 ] || { journalctl -u commscraft-core -n 50 --no-pager >&2; fail "not ready"; }
        sleep 1
    done
}
load() {
    [ -z "$LOADGEN" ] && return 0
    "$LOADGEN" --server core.example.test:5061 --resolve core.example.test=127.0.0.1:5061 \
        --ca "$T/ca.pem" --domain example.test --ntlm-domain EXAMPLE --password-file "$T/load.pw" \
        --prefix load --count 3 --rate 5 --watch 1 --hold 2 --authorized || fail "load generator: $1"
}

systemctl start commscraft-core.service
ready
pid=$(systemctl show -P MainPID commscraft-core.service)
label=$(ps -o label= -p "$pid" | sed 's/[[:space:]]*$//')
[ "$label" = "$LABEL" ] || fail "the server runs as '$label', not '$LABEL'"
load "first run"
systemctl restart commscraft-core.service
ready
load "after a restart"
[ -s /var/lib/commscraft-core/store.db ] || fail "no store written"
[ -s /var/lib/commscraft-core/audit-chain ] || fail "no audit chain written"
systemctl stop commscraft-core.service
sleep 1
d=$(denials)
[ -z "$d" ] || fail "denials while the server worked:
$d"

# The confinement holds: the domain or profile may not read /etc/shadow (root may without it).
case "$MAC" in
selinux) run() { runcon system_u:system_r:commscraft_core_t:s0 "$@"; } ;;
apparmor) run() { aa-exec -p commscraft-core -- "$@"; } ;;
esac
out=$(run /usr/bin/commscraft-core --check-config /etc/shadow 2>&1) && fail "read /etc/shadow"
case "$out" in
*"ermission denied"*) ;;
*) fail "refused for another reason: $out" ;;
esac
sleep 1
[ -n "$(denials)" ] || fail "no denial logged for /etc/shadow"
echo "confined test passed: $(basename "$P") as $LABEL"
