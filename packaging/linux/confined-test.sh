#!/bin/sh
# The confinement test of a CommSCraft Core package (SRV-SR-63), run as root on a booted system
# whose kernel enforces SELinux or AppArmor (a virtual machine, a runner): `confined-test.sh
# PACKAGE LOADGEN`. Installs the package with the system's package manager (which may update
# what it requires, e.g. a newer SELinux policy), starts the service with a throwaway test
# configuration (its own CA, keytab, SQLite, NTLM test mode for three load users,
# documentation names only), and checks:
#   - the framework enforces and the service runs in the package's domain or profile;
#   - the service gets ready, and three endpoints of the load generator sign in, watch presence
#     and exchange IMs through it (the store written under the confinement), also after a
#     restart;
#   - no denial of the server was logged while it worked;
#   - the media relay listens on its default TURN ports (3478 UDP, 5349 TLS);
#   - and the confinement holds: started by systemd as root, the program runs (`--version`) but
#     cannot read a file that the file modes let anyone read, and the denial names its domain
#     or profile.
set -eu

P=$(realpath "$1")
LOADGEN=$(realpath "$2")
fail() { echo "FAIL: $*" >&2; exit 1; }
# An artifact download loses the mode.
chmod 0755 "$LOADGEN"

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
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj /CN=core.example.test \
    -keyout "$T/server.key" -out "$T/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:core.example.test\nextendedKeyUsage=serverAuth\n' > "$T/ext"
openssl x509 -req -in "$T/server.csr" -CA "$T/ca.pem" -CAkey "$T/ca.key" -CAcreateserial -days 2 \
    -extfile "$T/ext" -out "$T/server.pem" 2>/dev/null
# The SIEM's collector (SRV-SR-64) and the node's client certificate for it.
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' > "$T/ext"
printf 'subjectAltName=DNS:core.example.test\nextendedKeyUsage=clientAuth\n' > "$T/client-ext"
for c in siem:ext client:client-ext; do
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj "/CN=${c%%:*}" \
        -keyout "$T/${c%%:*}.key" -out "$T/${c%%:*}.csr" 2>/dev/null
    openssl x509 -req -in "$T/${c%%:*}.csr" -CA "$T/ca.pem" -CAkey "$T/ca.key" -CAcreateserial \
        -days 2 -extfile "$T/${c#*:}" -out "$T/${c%%:*}.pem" 2>/dev/null
done
head -c 18 /dev/urandom | base64 > "$T/load.pw"
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$T/relay.key"
printf 'addent -password -p sip/core.example.test@EXAMPLE.TEST -k 1 -e aes256-cts-hmac-sha384-192\n%s\nwkt %s\nq\n' \
    "$(head -c 24 /dev/urandom | base64)" "$T/server.keytab" | ktutil > /dev/null
printf '[libdefaults]\ndefault_realm = EXAMPLE.TEST\npermitted_enctypes = aes256-cts-hmac-sha384-192\n' > "$T/krb5.conf"
cat > "$T/config.toml" <<EOF
[server]
fqdn = "core.example.test"
listen = "127.0.0.1:5061"
certificate = "$E/tls/server.pem"
private_key = "$E/tls/server.key"
domains = ["example.test"]

[store]
sqlite = "/var/lib/commscraft-core/store.db"

[health]
listen = "127.0.0.1:8444"

[relay]
secret_file = "$E/relay.key"
address = "192.0.2.10"
bind = "0.0.0.0"
tcp_port = 5349

[syslog]
server = "localhost:6514"
ca = "$E/tls/ca.pem"
certificate = "$E/tls/client.pem"
private_key = "$E/tls/client.key"

[ntlm_test_mode]
insecure = true
netbios_domain = "EXAMPLE"
EOF
for i in 1 2 3; do
    cat >> "$T/config.toml" <<EOF
[[ntlm_test_mode.users]]
user = "load0000$i"
password_file = "$E/load.pw"
principal = "load0000$i@EXAMPLE.TEST"
[[users]]
principal = "load0000$i@EXAMPLE.TEST"
sip = "sip:load0000$i@example.test"
EOF
done
# In place with their modes: secrets 0600 for the service, the configuration 0640.
install -d -o commscraft -g commscraft -m 0750 "$E/tls"
install -o commscraft -g commscraft -m 0600 "$T/server.key" "$T/client.key" "$E/tls/"
install -o commscraft -g commscraft -m 0644 "$T/server.pem" "$T/client.pem" "$T/ca.pem" "$E/tls/"
install -o commscraft -g commscraft -m 0600 "$T/load.pw" "$T/server.keytab" "$T/relay.key" "$E/"
install -m 0644 "$T/krb5.conf" "$E/"
install -g commscraft -m 0640 "$T/config.toml" "$E/"
mkdir -p /run/systemd/system/commscraft-core.service.d
printf '[Service]\nEnvironment=KRB5_CONFIG=%s/krb5.conf\n' "$E" > /run/systemd/system/commscraft-core.service.d/test.conf
systemctl daemon-reload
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
    "$LOADGEN" --server core.example.test:5061 --resolve core.example.test=127.0.0.1:5061 \
        --ca "$T/ca.pem" --domain example.test --ntlm-domain EXAMPLE --password-file "$T/load.pw" \
        --prefix load --count 3 --rate 5 --watch 1 --hold 2 --authorized || fail "load generator: $1"
}

# The collector (RFC 5425 over TLS) requires the client certificate and appends what it
# receives (every connection, both runs).
cat > "$T/siem.py" <<'EOF'
import socket, ssl, sys, threading
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.verify_mode = ssl.CERT_REQUIRED
ctx.load_verify_locations(sys.argv[1])
ctx.load_cert_chain(sys.argv[2], sys.argv[3])
out = open(sys.argv[4], "ab", buffering=0)
lock = threading.Lock()
def serve(c):
    try:
        with ctx.wrap_socket(c, server_side=True) as s:
            while data := s.recv(65536):
                with lock:
                    out.write(data)
    except (OSError, ssl.SSLError) as e:
        print("collector:", e, file=sys.stderr, flush=True)
l = socket.create_server(("127.0.0.1", 6514))
while True:
    c, _ = l.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
EOF
python3 -I "$T/siem.py" "$T/ca.pem" "$T/siem.pem" "$T/siem.key" "$T/siem.out" 2> "$T/siem.err" &
SIEM=$!
sleep 1
systemctl start commscraft-core.service
ready
pid=$(systemctl show -P MainPID commscraft-core.service)
label=$(ps -o label= -p "$pid" | sed 's/[[:space:]]*$//')
[ "$label" = "$LABEL" ] || fail "the server runs as '$label', not '$LABEL'"
ss -Hlun 'sport = :3478' | grep -q . || fail "the relay does not listen on UDP 3478"
ss -Hltn 'sport = :5349' | grep -q . || fail "the relay does not listen on TCP 5349"
load "first run"
systemctl restart commscraft-core.service
ready
load "after a restart"
[ -s /var/lib/commscraft-core/store.db ] || fail "no store written"
[ -s /var/lib/commscraft-core/audit-chain ] || fail "no audit chain written"
systemctl stop commscraft-core.service
sleep 1
kill "$SIEM" 2>/dev/null || :
wait "$SIEM" 2>/dev/null || :
grep -q '"type":"chain-start"' "$T/siem.out" && grep -q '"event":"sign-in"' "$T/siem.out" ||
    { cat "$T/siem.err" >&2; journalctl -q --no-pager -o cat -u commscraft-core | grep syslog >&2
      fail "the SIEM's collector got no audit lines"; }
d=$(denials)
[ -z "$d" ] || fail "denials while the server worked:
$d"

# The confinement holds: in the domain or profile the program runs, but cannot read a file that
# the file modes let anyone read (labelled var_t under SELinux, outside the profile's paths).
# run UNIT COMMAND...: started by systemd as root, as the service is (the caller's own domain
# may not enter the server's, nor may the server write to the caller's pipes); its output from
# the journal, its exit code from systemd-run.
run() {
    u=$1; shift
    rc=0
    systemd-run --quiet --wait --collect --unit "$u" "$@" || rc=$?
    journalctl -q --no-pager -o cat -u "$u"
    return "$rc"
}
run confined-test-version /usr/bin/commscraft-core --version | grep -q '^commscraft-core ' || fail "cannot run in the domain or profile"
mkdir -p /srv/confined-test
cp "$E/config.toml" /srv/confined-test/secret.toml
chmod 0644 /srv/confined-test/secret.toml
[ "$MAC" != selinux ] || restorecon -R /srv/confined-test
mark
out=$(run confined-test-secret /usr/bin/commscraft-core --check-config /srv/confined-test/secret.toml 2>&1) &&
    fail "read /srv/confined-test/secret.toml"
rm -rf /srv/confined-test
case "$out" in
*secret.toml*"os error 13"*) ;;
*) fail "refused for another reason: $out" ;;
esac
sleep 1
# The denial names the file and the server's domain or profile (the filter in denials).
denials | grep -q secret.toml || fail "no denial logged for secret.toml"
echo "confined test passed: $(basename "$P") as $LABEL"
