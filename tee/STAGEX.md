# StageX reproducible builds (stretch / follow-up)

The first cut (`tee/image/`) is *pinned-deterministic*. The goal of this
follow-up is **bit-for-bit reproducibility from source**, so that independent
parties rebuild the identical `OVMF`, `vmlinuz`, `initrd`, and therefore the
identical SEV-SNP measurement, with no trusted prebuilt binaries.

[StageX](https://stagex.tools/) is a container-native, full-source bootstrapped,
hermetic, deterministic toolchain that fits this exactly.

## Plan
1. Replace the `rust:1.91-bookworm` builder in `tee/image/Containerfile` with a
   StageX Rust toolchain stage (hash-locked, no network).
2. Build `zebrad` + `tee-gateway` reproducibly under StageX with `--locked` and a
   pinned `Cargo.lock`.
3. Build the guest **kernel** and **OVMF** (kernel-hashes enabled) as StageX
   stages so they are reproducible too — these feed the measurement directly.
4. Assemble the rootfs/initrd deterministically (already: fixed ext4 UUID +
   hash-seed, dm-verity).
5. Publish multi-party-signed digests for every artifact alongside
   `tee/measurements/<release>.json`.

## Acceptance
- Two independent rebuilds on different machines (ideally different CPU vendors,
  per StageX practice) yield identical artifact hashes and identical
  `measurement_hex`.
- `tee-verifier` against a live node matches that `measurement_hex`.
