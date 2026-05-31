#!/bin/sh
# Set up a dm-crypt volume for Zebra state + the gateway's ACME cache, keyed by
# a key derived inside the enclave from the SEV-SNP sealing key.
#
# Because the derivation is bound to the guest measurement + policy, the volume
# is only decryptable by this exact, attested image. If the underlying disk is
# blank (first boot) we format it; otherwise we unlock it. If no persistent disk
# is attached, we fall back to an ephemeral tmpfs (state is rebuilt from the P2P
# network; certs are re-issued).
set -eu

STATE_DEV="/dev/vdb"
MAPPER="sealed-state"
MOUNT="/var/lib"

derive_key() {
    # snpguest derives a key from the SNP-sealing root, bound to MEASUREMENT.
    # The derived key never leaves the enclave.
    snpguest key /run/sealed.key seal --vmpl 0 >/dev/null 2>&1
}

if [ -b "$STATE_DEV" ]; then
    derive_key
    if cryptsetup isLuks "$STATE_DEV" 2>/dev/null; then
        cryptsetup open --key-file /run/sealed.key "$STATE_DEV" "$MAPPER"
    else
        echo "[state] formatting new sealed state volume"
        cryptsetup luksFormat --batch-mode --key-file /run/sealed.key "$STATE_DEV"
        cryptsetup open --key-file /run/sealed.key "$STATE_DEV" "$MAPPER"
        mkfs.ext4 -q "/dev/mapper/$MAPPER"
    fi
    shred -u /run/sealed.key 2>/dev/null || rm -f /run/sealed.key
    mount "/dev/mapper/$MAPPER" "$MOUNT"
else
    echo "[state] no persistent disk; using ephemeral tmpfs state"
    mount -t tmpfs -o size=90% tmpfs "$MOUNT"
fi

mkdir -p /var/lib/zebra/.cache/zebra /var/lib/tee-gateway
