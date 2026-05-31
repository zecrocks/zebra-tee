#!/usr/bin/env bash
# Build the Zebra SEV-SNP guest image: rootfs -> ext4 + dm-verity -> initrd,
# then compute the expected launch measurement.
#
# Run this on a build host (ideally itself reproducible; StageX is the planned
# follow-up). Produces artifacts under tee/image/out/.
#
# Requires: docker or podman, mkfs.ext4, veritysetup, cpio, a pinned guest
# kernel (vmlinuz) and OVMF firmware built with the kernel-hashes feature.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$(dirname "$0")/out"
mkdir -p "$OUT"
ENGINE="${ENGINE:-docker}"

# Pinned, measured boot inputs. Point these at your reproducible kernel/OVMF.
KERNEL="${KERNEL:?set KERNEL=/path/to/vmlinuz (reproducible guest kernel)}"
OVMF="${OVMF:?set OVMF=/path/to/OVMF.fd (SNP, kernel-hashes enabled)}"
CMDLINE="${CMDLINE:-console=ttyS0 root=/dev/vda1 ro rootfstype=ext4 init=/init}"

echo "==> Building rootfs container"
"$ENGINE" build -f tee/image/Containerfile -t zebra-tee-rootfs "$REPO_ROOT"

echo "==> Exporting rootfs"
CID="$("$ENGINE" create zebra-tee-rootfs /bin/true)"
"$ENGINE" export "$CID" -o "$OUT/rootfs.tar"
"$ENGINE" rm "$CID" >/dev/null

echo "==> Building ext4 rootfs image (deterministic)"
ROOTDIR="$(mktemp -d)"
tar -C "$ROOTDIR" -xf "$OUT/rootfs.tar"
# Deterministic image: fixed size, zeroed timestamps, no random UUID.
rm -f "$OUT/rootfs.ext4"
mkfs.ext4 -q -d "$ROOTDIR" -U "11111111-1111-1111-1111-111111111111" \
    -E "hash_seed=22222222-2222-2222-2222-222222222222" \
    "$OUT/rootfs.ext4" 1024M
rm -rf "$ROOTDIR"

echo "==> Generating dm-verity hash tree"
veritysetup format "$OUT/rootfs.ext4" "$OUT/rootfs.verity" \
    | tee "$OUT/verity.info"
VERITY_ROOT="$(awk '/Root hash:/ {print $3}' "$OUT/verity.info")"
echo "    verity root: $VERITY_ROOT"

# The verity root hash goes on the (measured) kernel cmdline, so any tampering
# with the rootfs is detected at runtime AND changes the attested measurement.
FULL_CMDLINE="$CMDLINE verity.roothash=$VERITY_ROOT"

echo "==> Building initrd (unlocks + mounts the verity rootfs)"
# A minimal initramfs that sets up dm-verity then switch_roots is expected at
# tee/image/initramfs/. For brevity this script assumes a prebuilt initrd; see
# tee/README.md for the initramfs contents.
INITRD="${INITRD:?set INITRD=/path/to/initrd (verity-aware initramfs)}"
cp "$INITRD" "$OUT/initrd"

echo "==> Computing expected measurement"
RELEASE="$(git -C "$REPO_ROOT" rev-parse --short HEAD)" \
OVMF="$OVMF" KERNEL="$KERNEL" INITRD="$OUT/initrd" \
CMDLINE="$FULL_CMDLINE" VCPUS="${VCPUS:-4}" VCPU_TYPE="${VCPU_TYPE:-EPYC-v4}" \
    "$REPO_ROOT/tee/measure.sh"

cp "$KERNEL" "$OUT/vmlinuz"
cp "$OVMF" "$OUT/OVMF.fd"
echo "$FULL_CMDLINE" > "$OUT/cmdline"

cat <<EOF

==> Done. Artifacts in $OUT:
      vmlinuz, initrd, OVMF.fd, rootfs.ext4, rootfs.verity, cmdline
    Boot with: tee/host/launch.sh
    Measurement committed under tee/measurements/.
EOF
