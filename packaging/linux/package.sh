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
#   the server's mandatory access control (SRV-SR-63): on the RHEL family and SLES 16 the
#     SELinux policy module /usr/share/selinux/packages/targeted/commscraft_core.pp.bz2, built
#     here against the distribution's policy and installed by the package; on Debian, Ubuntu
#     and SLES 15 the AppArmor profile /etc/apparmor.d/commscraft-core (a configuration file),
#     loaded by the package. Both are enforcing, loaded before the service may start again.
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
# The target's mandatory access control (SRV-SR-63): SELinux on the RHEL family (Rocky, Alma
# and RHEL name rhel or fedora in ID_LIKE) and on SLES 16, AppArmor on Debian, Ubuntu and SLES 15.
# (Patterns in parentheses: bash 5.1 misreads a bare `pattern)` inside a command substitution.)
MAC=$(. /etc/os-release && case " $ID ${ID_LIKE:-} " in
(*" rhel "* | *" fedora "*) echo selinux ;;
(*" suse "* | *" opensuse "*) case "$VERSION_ID" in (15*) echo apparmor ;; (*) echo selinux ;; esac ;;
(*) echo apparmor ;;
esac)
SEMODULE=/usr/share/selinux/packages/targeted/commscraft_core.pp.bz2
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
case "$MAC" in
selinux)
    # Compiled against this distribution's reference policy; a missing interface fails here.
    mkdir -p "$W/selinux" "$R${SEMODULE%/*}"
    cp packaging/linux/selinux/commscraft_core.* "$W/selinux/"
    make -C "$W/selinux" -f /usr/share/selinux/devel/Makefile commscraft_core.pp
    bzip2 -9 -c "$W/selinux/commscraft_core.pp" > "$R$SEMODULE"
    chmod 0644 "$R$SEMODULE"
    ;;
apparmor)
    mkdir -p "$R/etc/apparmor.d"
    install -m 0644 packaging/linux/apparmor/commscraft-core "$R/etc/apparmor.d/$PKG"
    ;;
esac

# Maintainer script bodies, shared by both formats.
SETUP='systemd-sysusers /usr/lib/sysusers.d/commscraft-core.conf || :
systemd-tmpfiles --create /usr/lib/tmpfiles.d/commscraft-core.conf || :'
RESTART='if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
    systemctl try-restart commscraft-core.service '"'commscraft-core@*.service'"' || :
fi'
# The confinement is in force before the service may start again (SRV-SR-63), and leaves after
# the service stopped, while the profile file is still there (before rpm removes it). Where the
# system has the framework but loading fails, the package says so (the service would run
# unconfined); systems without it (containers) skip the step. The steps are those of the
# selinux-policy-devel RPM macros, written out: the same body serves DEB and RPM, and the policy
# stays a dependency only where it is installed (containers without it need none).
case "$MAC" in
selinux)
    # semodule loads the new policy itself where SELinux is enabled (no other tool needed).
    CONFINE='if [ -x /usr/sbin/semodule ] && [ -d /etc/selinux/targeted ]; then
    /usr/sbin/semodule -s targeted -X 200 -i '"$SEMODULE"' ||
        echo "commscraft-core: SELinux policy module not installed, the server runs unconfined" >&2
    if [ -e /sys/fs/selinux/enforce ]; then
        /usr/sbin/restorecon -R /usr/bin/commscraft-core /etc/commscraft-core /var/lib/commscraft-core 2>/dev/null || :
    fi
fi'
    UNCONFINE='if [ -x /usr/sbin/semodule ] && [ -d /etc/selinux/targeted ]; then
    /usr/sbin/semodule -s targeted -X 200 -r commscraft_core || :
fi'
    ;;
apparmor)
    CONFINE='if command -v apparmor_parser >/dev/null && [ -r /sys/kernel/security/apparmor/profiles ]; then
    apparmor_parser -r -T -W /etc/apparmor.d/commscraft-core ||
        echo "commscraft-core: AppArmor profile not loaded, the server runs unconfined" >&2
fi'
    UNCONFINE='if command -v apparmor_parser >/dev/null && [ -r /sys/kernel/security/apparmor/profiles ]; then
    apparmor_parser -R /etc/apparmor.d/commscraft-core 2>/dev/null || :
fi'
    ;;
esac
AFTER="$SETUP
$CONFINE
$RESTART"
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
    printf '#!/bin/sh\nset -e\n%s' "$(when '"$1" = remove' "$BEFORE_REMOVE
$UNCONFINE")" > "$R/DEBIAN/prerm"
    # The profile is the operator's to adapt: dpkg keeps changes on updates.
    echo "/etc/apparmor.d/$PKG" > "$R/DEBIAN/conffiles"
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
$(if [ "$MAC" = selinux ]; then
        # The module is built against this policy version: an older policy may lack its types.
        V=$(rpm -q --qf '%{VERSION}' selinux-policy-devel)
        echo "Requires: (selinux-policy-targeted >= $V if selinux-policy-targeted)"
        echo "Requires(post): (policycoreutils if selinux-policy-targeted)"
        echo "Requires(preun): (policycoreutils if selinux-policy-targeted)"
    fi)
%global debug_package %{nil}
%global __os_install_post %{nil}

%description
$DESCRIPTION

%install
cp -a $R/. %{buildroot}/

%post
$AFTER

%preun
$(when '"$1" -eq 0' "$BEFORE_REMOVE
$UNCONFINE")

%postun
$AFTER_REMOVE

%files
%license /usr/share/licenses/$PKG
%doc /usr/share/doc/$PKG
/usr/bin/commscraft-core*
/usr/lib/systemd/system/commscraft-core*.service
/usr/lib/sysusers.d/$PKG.conf
/usr/lib/tmpfiles.d/$PKG.conf
$(case "$MAC" in
    (selinux) echo "$SEMODULE" ;;
    (apparmor) echo "%config(noreplace) /etc/apparmor.d/$PKG" ;;
    esac)
EOF
    rpmbuild --define "_topdir $W/rpm" --define "_rpmdir $OUT" \
        --define "_rpmfilename $PKG-$PKG_VERSION-$DIST-%{ARCH}.rpm" -bb "$W/$PKG.spec"
    ;;
*)
    echo "usage: package.sh deb|rpm OUTDIR [VERSION]" >&2
    exit 2
    ;;
esac
