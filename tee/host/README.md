# Bare-metal SEV-SNP host prerequisites

`tee/host/launch.sh` runs the Zebra guest as an AMD SEV-SNP confidential VM on a
bare-metal EPYC host you control.

## Hardware
- AMD EPYC **Milan (7003)** or **Genoa (9004)** or newer.
- **SEV-SNP enabled in firmware/BIOS** (often "SNP Memory Coverage" / "SEV-SNP
  Support" / "SMEE"). Set the minimum SEV-SNP ASID count as needed.

## Host software
- Linux host kernel with SEV-SNP host support (mainline ≥ 6.11 has it; otherwise
  use AMD's `sev-snp` host kernel branch).
- QEMU ≥ 9.x built with SEV-SNP support.
- AMD SEV firmware (`amd-sev` / `sev-guest` host components) loaded; `/dev/sev`
  present on the host.
- `cryptsetup` + `veritysetup` (build host).

Verify the host is SNP-capable:

```bash
dmesg | grep -i -e sev -e snp        # expect "SEV-SNP enabled"
cat /sys/module/kvm_amd/parameters/sev_snp   # expect Y
ls -l /dev/sev                       # host SEV device
```

## AMD KDS reachability
The guest fetches the chip's VCEK and the ASK/ARK chain from AMD's Key
Distribution Service (`https://kdsintf.amd.com`). Allow outbound HTTPS to that
host from the guest, or pre-seed the certs into the gateway cache. Verifiers may
fetch from KDS independently.

## Networking
`launch.sh` uses QEMU user networking with host-forwards for 443 (HTTPS), 80
(ACME HTTP-01), and 8233 (Zcash P2P). For production, replace with a bridged/tap
NIC and a real public IP, and set `network.external_addr` in the Zebra config.

## Guest policy
The launch sets a SEV-SNP guest policy with **debug disabled** and **migration
disabled**. `tee-verifier` checks the debug bit; do not relax it.
