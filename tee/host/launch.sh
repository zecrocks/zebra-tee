#!/usr/bin/env bash
# Launch the Zebra guest as an AMD SEV-SNP confidential VM on a bare-metal EPYC
# host. Run as root on a host whose kernel + QEMU support SEV-SNP and whose AMD
# SEV firmware is loaded. See tee/host/README.md for host prerequisites.
set -euo pipefail

ART="${ART:-$(cd "$(dirname "$0")/../image/out" && pwd)}"
QEMU="${QEMU:-qemu-system-x86_64}"
MEM="${MEM:-16384}"
VCPUS="${VCPUS:-4}"

KERNEL="$ART/vmlinuz"
INITRD="$ART/initrd"
OVMF="$ART/OVMF.fd"
ROOTFS="$ART/rootfs.ext4"
CMDLINE="$(cat "$ART/cmdline")"

# Optional persistent, enclave-sealed state disk (see setup-sealed-state.sh).
STATE_DISK="${STATE_DISK:-$ART/state.img}"
if [ ! -e "$STATE_DISK" ]; then
    echo "==> Creating 512G sparse state disk at $STATE_DISK"
    truncate -s 512G "$STATE_DISK"
fi

# SEV-SNP guest policy: debug DISABLED, migration DISABLED, SMT per host. These
# bits are reflected in the attestation report and checked by tee-verifier.
SEV_POLICY="0x30000"   # bit16 reserved=1, bit17 reserved=1; debug(19)=0, migrate(18)=0

echo "==> Launching SEV-SNP guest (VCPUS=$VCPUS MEM=${MEM}MiB)"
exec "$QEMU" \
    -enable-kvm \
    -cpu EPYC-v4 \
    -machine q35,confidential-guest-support=sev0,memory-backend=ram1,kernel-irqchip=split \
    -object memory-backend-memfd,id=ram1,size=${MEM}M,share=true,prealloc=false \
    -object sev-snp-guest,id=sev0,cbitpos=51,reduced-phys-bits=1,policy=${SEV_POLICY} \
    -smp ${VCPUS} \
    -m ${MEM}M \
    -no-reboot \
    -bios "$OVMF" \
    -kernel "$KERNEL" \
    -initrd "$INITRD" \
    -append "$CMDLINE" \
    -drive if=virtio,format=raw,file="$ROOTFS",readonly=on \
    -drive if=virtio,format=raw,file="$STATE_DISK" \
    -netdev user,id=net0,hostfwd=tcp::443-:443,hostfwd=tcp::80-:80,hostfwd=tcp::8233-:8233 \
    -device virtio-net-pci,netdev=net0 \
    -nographic
