#!/bin/sh
# Live check of the TLS profile (SRV-SR-01, BSI TR-02102-2): the server must complete a TLS 1.3
# handshake with the given CA, with secp384r1 and the hybrid post-quantum group
# SecP384r1MLKEM1024 (needs OpenSSL 3.5 or later, else skipped), and must refuse ChaCha20,
# X25519, P-256, the smaller hybrids and TLS 1.1.
# Usage: check-tls.sh HOST[:PORT] CA.pem [SNI]
set -eu
TARGET=$1                                   # host:port of the server
case $TARGET in *:*) ;; *) TARGET=$TARGET:5061 ;; esac   # SIP over TLS by default
CA=$2                                       # trust anchor of the server certificate
SNI=${3:-${TARGET%:*}}                      # name in the certificate
FAIL=0                                      # number of failed checks

# Runs one handshake and prints the negotiated cipher, or nothing when it failed.
handshake() {
    echo | timeout 10 openssl s_client -connect "$TARGET" -servername "$SNI" -CAfile "$CA" \
        -verify_return_error "$@" 2>/dev/null | sed -n 's/.*Cipher is \(.*\)/\1/p' | grep -v '(NONE)' || true
}

# Expects a handshake to succeed.
must_work() {
    R=$(handshake "$@")
    if [ -n "$R" ]; then echo "ok      $* -> $R"; else echo "FAILED  $* (no handshake)"; FAIL=$((FAIL + 1)); fi
}

# Expects a handshake to be refused.
must_fail() {
    R=$(handshake "$@")
    if [ -z "$R" ]; then echo "ok      $* refused"; else echo "FAILED  $* -> $R"; FAIL=$((FAIL + 1)); fi
}

must_work -tls1_3
must_work -tls1_2 -cipher ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
must_fail -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256
must_fail -tls1_2 -cipher ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
must_fail -tls1_3 -groups X25519
must_work -tls1_3 -groups secp384r1
must_fail -tls1_3 -groups prime256v1
must_fail -tls1_2 -groups prime256v1 -cipher ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
# Hybrid post-quantum key exchange (OpenSSL 3.5 names; older OpenSSL cannot test it).
if openssl list -kem-algorithms 2>/dev/null | grep -qi 'mlkem'; then
    must_work -tls1_3 -groups SecP384r1MLKEM1024
    must_fail -tls1_3 -groups SecP256r1MLKEM768
    must_fail -tls1_3 -groups X25519MLKEM768
else
    echo "skipped post-quantum groups (OpenSSL without ML-KEM)"
fi
must_fail -tls1_1
exit $FAIL
