#!/bin/sh
# Installation, update and removal test of a CommSCraft Core package (SRV-SR-48), run as root in
# a fresh container of the target distribution: `install-test.sh PACKAGE`. Checks what the
# package promises – the programs run, the system user exists without a login shell, the
# configuration folder is 0750 root:commscraft, the units pass `systemd-analyze verify`, the
# system SQLite is not linked – then installs the same package again (the update path: scripts
# run with an existing installation, a configuration of the operator stays), and removes it
# (programs, units and the links of enabled nodes gone, the operator's configuration kept).
# The confinement (SRV-SR-63): with the framework's tools installed first, the SELinux module is
# in the policy store (and gone after removal) or the AppArmor profile parses against the
# system's abstractions; containers enforce neither, packaging/linux/confined-test.sh does.
set -eu

P=$(realpath "$1")
case "$P" in
*.deb) KIND=apt ;;
*.rpm) if command -v zypper >/dev/null; then KIND=zypper; else KIND=dnf; fi ;;
*) echo "not a package: $P" >&2; exit 2 ;;
esac

# pm install|reinstall|remove: the distribution's own package manager, without questions;
# reinstall runs every maintainer script again over the existing installation.
pm() {
    case "$KIND.$1" in
    apt.install | apt.reinstall)
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q --reinstall "$P" ;;
    apt.remove) DEBIAN_FRONTEND=noninteractive apt-get remove -y -q commscraft-core ;;
    dnf.install) dnf -y -q install "$P" ;;
    dnf.reinstall) dnf -y -q reinstall "$P" ;;
    dnf.remove) dnf -y -q remove commscraft-core ;;
    zypper.install | zypper.reinstall)
        zypper --non-interactive --no-gpg-checks install --allow-unsigned-rpm --force "$P" ;;
    zypper.remove) zypper --non-interactive remove commscraft-core ;;
    esac
}

fail() { echo "FAIL: $*" >&2; exit 1; }

check_etc() {
    m=$(stat -c '%a %U %G' /etc/commscraft-core)
    [ "$m" = "750 root commscraft" ] || fail "/etc/commscraft-core is $m $1"
}

# The package's framework, from its contents.
case "$KIND" in
apt) MAC=apparmor ;;
*) if rpm -qlp "$P" | grep -q '/selinux/packages/'; then MAC=selinux; else MAC=apparmor; fi ;;
esac
# extra PACKAGE...: the framework's tools, where the system's repositories have them.
extra() {
    case "$KIND" in
    apt) DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@" ;;
    dnf) dnf -y -q install "$@" ;;
    zypper) zypper --non-interactive install "$@" ;;
    esac
}
[ "$KIND" != apt ] || apt-get update -q
case "$MAC.$KIND" in
selinux.*) extra selinux-policy-targeted policycoreutils || echo "no SELinux tools here" ;;
apparmor.zypper) extra apparmor-parser apparmor-abstractions || echo "no AppArmor tools here" ;;
apparmor.*) extra apparmor || echo "no AppArmor tools here" ;;
esac
pm install

commscraft-core --version | grep -q '^commscraft-core ' || fail "commscraft-core does not run"
commscraft-core-admin --help | grep -q '^usage: commscraft-core-admin ' ||
    fail "commscraft-core-admin does not run"
getent passwd commscraft >/dev/null || fail "no user commscraft"
shell=$(getent passwd commscraft | cut -d: -f7)
case "$shell" in */nologin|*/false) ;; *) fail "user commscraft has the shell $shell" ;; esac
check_etc "after installation"
for u in commscraft-core.service commscraft-core@.service; do
    grep -q '^ExecStart=/usr/bin/commscraft-core ' "/usr/lib/systemd/system/$u" ||
        fail "$u missing or not starting /usr/bin/commscraft-core"
done
grep -q '^CapabilityBoundingSet=$' /usr/lib/systemd/system/commscraft-core@.service ||
    fail "commscraft-core@.service holds a capability"
if command -v systemd-analyze >/dev/null; then
    # Without a running systemd only the unit files themselves are checked.
    out=$(systemd-analyze verify --man=no /usr/lib/systemd/system/commscraft-core.service \
        /usr/lib/systemd/system/commscraft-core@node1.service 2>&1 |
        grep -v 'Failed to determine\|not running\|System has not been booted' || :)
    [ -z "$out" ] || fail "systemd-analyze verify: $out"
fi
# Every library resolves on this system, and SQLite is built in (no system library).
command -v ldd >/dev/null || fail "no ldd"
for b in /usr/bin/commscraft-core /usr/bin/commscraft-core-admin; do
    libs=$(ldd "$b") || fail "ldd $b failed"
    case "$libs" in *"not found"*) fail "$b: $libs" ;; *sqlite*) fail "$b links the system SQLite" ;; esac
done

case "$MAC" in
selinux)
    if command -v semodule >/dev/null; then
        semodule -l | grep -qx commscraft_core || fail "SELinux module not installed"
        [ "$(matchpathcon -n /usr/bin/commscraft-core)" = system_u:object_r:commscraft_core_exec_t:s0 ] ||
            fail "no file context for /usr/bin/commscraft-core"
    else
        echo "SELinux check skipped: no semodule"
    fi
    ;;
apparmor)
    [ -f /etc/apparmor.d/commscraft-core ] || fail "no AppArmor profile"
    if command -v apparmor_parser >/dev/null; then
        apparmor_parser -Q -K -T /etc/apparmor.d/commscraft-core || fail "AppArmor profile does not parse"
    else
        echo "AppArmor check skipped: no apparmor_parser"
    fi
    [ "$KIND" != apt ] || dpkg-query -W -f='${Conffiles}' commscraft-core | grep -q apparmor.d/commscraft-core ||
        fail "AppArmor profile not a configuration file"
    ;;
esac

# The update path: an operator's configuration stays.
echo '# operator' > /etc/commscraft-core/config.toml
pm reinstall
grep -q '^# operator' /etc/commscraft-core/config.toml || fail "configuration replaced on update"
check_etc "after the update"

# A further node the operator enabled is disabled with the package, not started again later.
systemctl enable commscraft-core@node1.service >/dev/null 2>&1 ||
    fail "systemctl enable commscraft-core@node1 failed"
pm remove
! ls /etc/systemd/system/*.wants/commscraft-core@* >/dev/null 2>&1 ||
    fail "enabled node left after removal: $(ls /etc/systemd/system/*.wants/commscraft-core@*)"
[ ! -e /usr/bin/commscraft-core ] || fail "program left after removal"
[ ! -e /usr/lib/systemd/system/commscraft-core.service ] || fail "unit left after removal"
[ -f /etc/commscraft-core/config.toml ] || fail "the operator's configuration was removed"
if [ "$MAC" = selinux ] && command -v semodule >/dev/null; then
    ! semodule -l | grep -qx commscraft_core || fail "SELinux module left after removal"
fi
echo "install test passed: $(basename "$P")"
