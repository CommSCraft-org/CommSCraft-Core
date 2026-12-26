#!/bin/sh
# Native package of the CommSCraft Core (SRV-SR-48): `package.sh deb|rpm OUTDIR [VERSION]`, run
# from the repository root after `cargo auditable build --release --locked -p commscraft-core
# -p commscraft-core-admin` inside the target distribution's own container. VERSION defaults to
# the workspace version in Cargo.toml.
#
# Contents, the same in both formats:
#   /usr/bin/commscraft-core, /usr/bin/commscraft-core-admin
#   /usr/lib/systemd/system/commscraft-core.service, and commscraft-core@.service derived from it
#     for further nodes on the same host (media, relay, edge): /etc/commscraft-core/INSTANCE.toml,
#     state in /var/lib/commscraft-core/INSTANCE, the same hardening
#   /usr/lib/sysusers.d/commscraft-core.conf (system user and group `commscraft`)
#   /usr/lib/tmpfiles.d/commscraft-core.conf (/etc/commscraft-core 0750 root:commscraft)
#   /usr/share/doc/commscraft-core/ (README, configuration and krb5.conf examples, TLS check)
#   /usr/share/licenses/commscraft-core/ (MIT, Apache-2.0)
# The package creates the user and the configuration folder, never a configuration, a key or a
# keytab; it neither enables nor starts the service (that needs the operator's configuration),
# restarts it on an update only if it runs, and stops it on removal. The database is migrated
# by the program at its start, never by a package script.
# The maintainer scripts are written literally: their $1 is expanded when they run.
# shellcheck disable=SC1091,SC2016
set -eu

FORMAT=$1
OUT=$2
PKG_VERSION=${3:-$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)}
# A pre-release (1.0.0-rc.1) sorts before its release with `~` in both formats; rpm refuses `-`
# in a version and dpkg would read the rest as a Debian revision.
PKG_VERSION=$(printf '%s' "$PKG_VERSION" | tr '-' '~')
case "$PKG_VERSION" in
[0-9]*) ;;
*) echo "not a package version: $PKG_VERSION" >&2; exit 2 ;;
esac
PKG=commscraft-core
# The distribution and its version, for the file name (e.g. debian13, rocky9.7).
DIST=$(. /etc/os-release && echo "$ID$VERSION_ID")
BIN=${CARGO_TARGET_DIR:-target}/release
SUMMARY="CommSCraft Core – server for CommSCraft Connect"
DESCRIPTION="A highly available communication server for the CommSCraft Connect client:
registrar and authentication (Kerberos, TLS-DSK, OIDC tokens), presence, instant messaging,
address book, conferencing with audio, video and screen sharing, end-to-end encrypted
meetings, media relays and an edge for access from outside."

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
R=$W/root
UNITS=$R/usr/lib/systemd/system
mkdir -p "$R/usr/bin" "$UNITS" "$R/usr/lib/sysusers.d" "$R/usr/lib/tmpfiles.d" \
    "$R/usr/share/doc/$PKG" "$R/usr/share/licenses/$PKG"
install -m 0755 "$BIN/commscraft-core" "$BIN/commscraft-core-admin" "$R/usr/bin/"
# The package installs to /usr/bin; the unit in deploy/ names /usr/local/bin (manual install).
sed 's|/usr/local/bin/|/usr/bin/|g' deploy/commscraft-core.service > "$UNITS/$PKG.service"
sed -e 's|^Description=CommSCraft Core$|Description=CommSCraft Core node %i|' \
    -e 's|/etc/commscraft-core/config.toml|/etc/commscraft-core/%i.toml|g' \
    -e 's|^Environment=KRB5CCNAME=MEMORY:commscraft-ldap$|&-%i|' \
    -e 's|^\(ReadWritePaths=/var/lib/commscraft-core\)$|\1/%i|' \
    -e 's|^\(StateDirectory=commscraft-core\)$|\1/%i|' \
    -e '/^# Only for Autodiscover on port 443/,/^# AmbientCapabilities=)\.$/c\
# No capability: an edge on port 443 adds it in a drop-in (`systemctl edit commscraft-core@NAME`).' \
    -e 's|^\(CapabilityBoundingSet=\).*|\1|' -e 's|^\(AmbientCapabilities=\).*|\1|' \
    "$UNITS/$PKG.service" > "$UNITS/$PKG@.service"
# Every substitution must have hit: the template shares no state with the main unit and holds
# no capability.
if [ "$(grep -c '%i' "$UNITS/$PKG@.service")" -ne 6 ] ||
    ! grep -q '^CapabilityBoundingSet=$' "$UNITS/$PKG@.service" ||
    ! grep -q '^AmbientCapabilities=$' "$UNITS/$PKG@.service" ||
    grep -q 'outlives updates' "$UNITS/$PKG@.service"; then
    echo "commscraft-core@.service: deploy/commscraft-core.service changed shape" >&2
    exit 1
fi
chmod 0644 "$UNITS"/*
install -m 0644 packaging/linux/sysusers.conf "$R/usr/lib/sysusers.d/$PKG.conf"
install -m 0644 packaging/linux/tmpfiles.conf "$R/usr/lib/tmpfiles.d/$PKG.conf"
install -m 0644 deploy/README.md deploy/config.example.toml deploy/krb5.conf.example \
    "$R/usr/share/doc/$PKG/"
install -m 0755 deploy/check-tls.sh "$R/usr/share/doc/$PKG/"
install -m 0644 LICENSE-MIT LICENSE-APACHE "$R/usr/share/licenses/$PKG/"

# Maintainer script bodies, shared by both formats.
AFTER='systemd-sysusers /usr/lib/sysusers.d/commscraft-core.conf || :
systemd-tmpfiles --create /usr/lib/tmpfiles.d/commscraft-core.conf || :
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
    systemctl try-restart commscraft-core.service '"'commscraft-core@*.service'"' || :
fi'
BEFORE_REMOVE='if [ -d /run/systemd/system ]; then
    systemctl stop commscraft-core.service '"'commscraft-core@*.service'"' || :
fi
systemctl disable commscraft-core.service || :
# Enabled further nodes too, so that a later installation starts none of them unasked.
for l in /etc/systemd/system/*.wants/commscraft-core@?*.service; do
    [ -L "$l" ] && systemctl disable "${l##*/}" || :
done'
AFTER_REMOVE='if [ -d /run/systemd/system ]; then systemctl daemon-reload || :; fi'
# A body that runs only when the script's arguments pass the test CONDITION.
when() { printf 'if [ %s ]; then\n%s\nfi\n' "$1" "$2"; }

mkdir -p "$OUT"
case "$FORMAT" in
deb)
    mkdir -p "$R/DEBIAN"
    # The libraries the programs link (Kerberos from the distribution, SQLite built in).
    mkdir -p "$W/debian" && : > "$W/debian/control"
    (cd "$W" && dpkg-shlibdeps -O "$R/usr/bin/commscraft-core" "$R/usr/bin/commscraft-core-admin") \
        > "$W/shlibs"
    DEPENDS=$(sed -n 's/^shlibs:Depends=//p' "$W/shlibs")
    case "$DEPENDS" in
    *libgssapi-krb5*) ;;
    *) echo "dpkg-shlibdeps found no Kerberos dependency: $DEPENDS" >&2; exit 1 ;;
    esac
    cat > "$R/DEBIAN/control" <<EOF
Package: $PKG
Version: $PKG_VERSION
Architecture: $(dpkg --print-architecture)
Maintainer: CommSCraft <noreply@github.com>
Depends: $DEPENDS, ca-certificates, systemd
Installed-Size: $(du -sk --exclude=DEBIAN "$R" | cut -f1)
Section: net
Priority: optional
Homepage: https://github.com/CommSCraft-org/CommSCraft-Core
Description: $SUMMARY
$(printf '%s\n' "$DESCRIPTION" | sed 's/^/ /')
EOF
    printf '#!/bin/sh\nset -e\n%s' "$(when '"$1" = configure' "$AFTER")" > "$R/DEBIAN/postinst"
    printf '#!/bin/sh\nset -e\n%s' "$(when '"$1" = remove' "$BEFORE_REMOVE")" > "$R/DEBIAN/prerm"
    printf '#!/bin/sh\nset -e\n%s\n' "$AFTER_REMOVE" > "$R/DEBIAN/postrm"
    chmod 0755 "$R/DEBIAN/postinst" "$R/DEBIAN/prerm" "$R/DEBIAN/postrm"
    dpkg-deb --root-owner-group --build "$R" "$OUT/$PKG-$PKG_VERSION-$DIST-$(uname -m).deb"
    ;;
rpm)
    cat > "$W/$PKG.spec" <<EOF
Name: $PKG
Version: $PKG_VERSION
Release: 1
Summary: $SUMMARY
License: MIT OR Apache-2.0
URL: https://github.com/CommSCraft-org/CommSCraft-Core
Requires: ca-certificates
Requires: systemd
Requires(post): systemd
%global debug_package %{nil}
%global __os_install_post %{nil}

%description
$DESCRIPTION

%install
cp -a $R/. %{buildroot}/

%post
$AFTER

%preun
$(when '"$1" -eq 0' "$BEFORE_REMOVE")

%postun
$AFTER_REMOVE

%files
%license /usr/share/licenses/$PKG
%doc /usr/share/doc/$PKG
/usr/bin/commscraft-core*
/usr/lib/systemd/system/commscraft-core*.service
/usr/lib/sysusers.d/$PKG.conf
/usr/lib/tmpfiles.d/$PKG.conf
EOF
    rpmbuild --define "_topdir $W/rpm" --define "_rpmdir $OUT" \
        --define "_rpmfilename $PKG-$PKG_VERSION-$DIST-%{ARCH}.rpm" -bb "$W/$PKG.spec"
    ;;
*)
    echo "usage: package.sh deb|rpm OUTDIR [VERSION]" >&2
    exit 2
    ;;
esac
