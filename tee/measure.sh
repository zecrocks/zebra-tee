#!/usr/bin/env bash
# Compute the expected SEV-SNP launch measurement for the built artifacts and
# emit tee/measurements/<release>.json.
#
# A verifier recomputes this exact value from the same published inputs and
# compares it to the AMD-signed report's MEASUREMENT field. That is what proves
# the *published open-source code* is what is actually running.
#
# Requires: sev-snp-measure (pip install sev-snp-measure), sha384sum.
set -euo pipefail

OVMF="${OVMF:?path to measured OVMF firmware}"
KERNEL="${KERNEL:?path to vmlinuz}"
INITRD="${INITRD:?path to initrd}"
CMDLINE="${CMDLINE:?exact kernel command line}"
VCPUS="${VCPUS:-4}"
VCPU_TYPE="${VCPU_TYPE:-EPYC-v4}"
RELEASE="${RELEASE:-$(git rev-parse --short HEAD)}"
OUT_DIR="$(cd "$(dirname "$0")" && pwd)/measurements"
mkdir -p "$OUT_DIR"

# The launch measurement. --vmm-type none == direct QEMU/KVM (not Azure/GCP).
MEASUREMENT="$(sev-snp-measure \
    --mode snp \
    --vcpus "$VCPUS" \
    --vcpu-type "$VCPU_TYPE" \
    --ovmf "$OVMF" \
    --kernel "$KERNEL" \
    --initrd "$INITRD" \
    --append "$CMDLINE" \
    --output-format hex)"

sha384() { sha384sum "$1" | awk '{print $1}'; }

OUT="$OUT_DIR/${RELEASE}.json"
cat >"$OUT" <<JSON
{
  "release": "${RELEASE}",
  "source_commit": "$(git rev-parse HEAD)",
  "measurement_hex": "${MEASUREMENT}",
  "vcpu_type": "${VCPU_TYPE}",
  "vcpu_count": ${VCPUS},
  "cmdline": "${CMDLINE}",
  "ovmf_sha384": "$(sha384 "$OVMF")",
  "kernel_sha384": "$(sha384 "$KERNEL")",
  "initrd_sha384": "$(sha384 "$INITRD")"
}
JSON

echo "Wrote $OUT"
echo "Expected measurement: $MEASUREMENT"
echo
echo "Verifiers run:  tee-verifier --host <domain> --ark-file <ark.pem> \\"
echo "                  --measurements-file $OUT"
