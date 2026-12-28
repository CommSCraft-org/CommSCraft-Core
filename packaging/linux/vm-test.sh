#!/bin/sh
# Runs packaging/linux/confined-test.sh in a throwaway virtual machine (SRV-SR-63): `vm-test.sh
# CLOUD-IMAGE.qcow2 PACKAGE [LOADGEN]`. The image (a distribution's cloud image, e.g. Rocky
# Linux GenericCloud, SELinux enforcing) boots once from a copy-on-write overlay under KVM
# behind QEMU's user-mode NAT (the package manager may fetch what the package requires); cloud-init (NoCloud seed) runs the test from the seed disk, which also
# carries the package; the result comes back on the serial console. Needs qemu-system-x86_64,
# qemu-img, /dev/kvm and genisoimage or mkisofs. Exit code 0 only if the test passed.
set -eu

IMAGE=$(realpath "$1")
PKG=$(realpath "$2")
LOADGEN=${3:+$(realpath "$3")}
W=$(mktemp -d "${TMPDIR:-/var/tmp}/vm-test.XXXXXX")
trap 'rm -rf "$W"' EXIT
HERE=$(dirname "$(realpath "$0")")

mkdir -p "$W/seed"
cp "$PKG" "$HERE/confined-test.sh" "$W/seed/"
[ -z "$LOADGEN" ] || cp "$LOADGEN" "$W/seed/loadgen"
printf 'instance-id: confined-test\nlocal-hostname: confined-test\n' > "$W/seed/meta-data"
# The seed disk is mounted read-only; the test runs from a copy. Every line of its output goes
# to the console with a prefix, so that the boot messages cannot be taken for it; its exit
# code goes to a file.
cat > "$W/seed/user-data" <<EOF
#cloud-config
runcmd:
  - - sh
    - -c
    - |
      mkdir -p /run/ct /run/ct-seed && mount -o ro LABEL=cidata /run/ct-seed && cp /run/ct-seed/* /run/ct/
      chmod +x /run/ct/loadgen 2>/dev/null
      { sh /run/ct/confined-test.sh /run/ct/$(basename "$PKG") $([ -z "$LOADGEN" ] || echo /run/ct/loadgen); echo \$? > /run/ct/rc; } 2>&1 | sed 's/^/CT: /' > /dev/ttyS0
      echo "CT-EXIT=\$(cat /run/ct/rc 2>/dev/null || echo unknown)" > /dev/ttyS0
      poweroff
EOF
ISO=$(command -v genisoimage || command -v mkisofs)
"$ISO" -quiet -o "$W/seed.iso" -V cidata -J -r "$W/seed"
qemu-img create -q -f qcow2 -F qcow2 -b "$IMAGE" "$W/disk.qcow2" 20G

timeout 1200 qemu-system-x86_64 -enable-kvm -cpu host -m 2048 -smp 2 -no-reboot \
    -drive "file=$W/disk.qcow2,if=virtio" -drive "file=$W/seed.iso,media=cdrom,readonly=on" \
    -nic user,model=virtio -display none -serial "file:$W/serial.log" || echo "qemu ended with $?"
sed -n 's/\r$//; s/^CT: //p' "$W/serial.log"
grep -q '^CT-EXIT=0' "$W/serial.log" || {
    echo "FAIL: the confined test in $(basename "$IMAGE") did not pass; console tail:" >&2
    tail -n 40 "$W/serial.log" >&2
    exit 1
}
