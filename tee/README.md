# Zebra in a TEE (AMD SEV-SNP)

Run a Zebra Zcash full node inside an **AMD SEV-SNP** confidential VM so that
anyone connecting can cryptographically verify:

1. the **TLS certificate** for all RPC was **generated inside the enclave** (its
   private key never existed outside the TEE), and
2. the **exact open-source code** in this repository is what is running, and
3. the node is configured to **not log user requests**.

The public TLS certificate is a normal **Let's Encrypt** cert, so ordinary
clients and browsers connect without any special software. Provenance is proven
separately, on demand, with the `tee-verifier` tool.

> Hardware note: SEV-SNP requires a bare-metal AMD EPYC host (Milan / 7003 or
> Genoa / 9004+) with SNP enabled in firmware. The Rust components build and
> unit-test anywhere; the live attestation path requires the hardware. This
> directory contains the build/launch/verify tooling and an operator runbook.

---

## How the proof works

```
 AMD root key (ARK, pinned by the verifier)
        │ signs
 AMD SEV intermediate (ASK)
        │ signs
 VCEK (this chip + this firmware TCB)
        │ signs
 Attestation report  ──► MEASUREMENT   = hash of (OVMF + kernel + initrd + cmdline + cpus)
                    │                     ⇒ recomputed offline from published artifacts
                    └─► REPORT_DATA     = SHA-512( SPKI of the served TLS cert )
                                          ⇒ binds the live cert key to THIS enclave
```

- **Code identity:** `MEASUREMENT` is the SEV-SNP launch measurement. We publish
  the exact `OVMF`, `vmlinuz`, `initrd`, kernel command line, and vCPU config in
  `tee/measurements/<release>.json`. A verifier recomputes the measurement with
  [`sev-snp-measure`](https://github.com/virtee/sev-snp-measure) and compares.
- **Certificate binding:** the gateway generates the TLS key inside the enclave,
  obtains a Let's Encrypt cert for it, then requests a report with
  `REPORT_DATA = SHA-512(SubjectPublicKeyInfo)`. A verifier observing the live
  cert recomputes this and compares — so a valid bundle cannot be replayed in
  front of a different certificate.
- **No request logging:** Zebra is built and configured with
  `log_rpc_requests = false` (`tee/config/zebra-tee.toml`), which strips RPC
  method names and bodies from logs and metrics
  (`zebra-rpc/src/server.rs`, `rpc_tracing.rs`, `rpc_metrics.rs`), and the image
  ships no log file, no journald, no Prometheus endpoint, and no log shipper.
  Because all of this is inside the measured image, it is auditable from source.

## Components

| Path | What it is |
| --- | --- |
| `tee-attestation/` | Shared bundle types, the `REPORT_DATA = SHA-512(SPKI)` rule, SNP report generation (`guest`) and AMD-chain verification (`verify`). |
| `tee-gateway/` | Runs in the enclave: in-TEE Let's Encrypt (ACME HTTP-01), SEV-SNP report, serves `/.well-known/tee/attestation`, TLS-terminating reverse proxy to loopback `zebrad`. |
| `tee-verifier/` | Standalone CLI a client runs to verify a live endpoint. |
| `tee/config/` | The measured Zebra + gateway configs. |
| `tee/image/` | Reproducible guest rootfs, init, dm-verity, image build. |
| `tee/host/` | Bare-metal SEV-SNP launch script + host prerequisites. |
| `tee/measurements/` | Published expected measurements per release. |
| `tee/amd-roots/` | Pinned AMD root (ARK) certificates. |

Zebra change for the no-logging guarantee: the new `rpc.log_rpc_requests` config
flag (default `true` upstream; `false` in the TEE image).

---

## Build, launch, verify

### 1. Build the guest image (on a build host)

```bash
export KERNEL=/path/to/vmlinuz          # reproducible guest kernel
export OVMF=/path/to/OVMF.fd            # SNP firmware, kernel-hashes enabled
export INITRD=/path/to/initrd          # verity-aware initramfs (see below)
tee/image/build-image.sh
```

This builds `zebrad` + `tee-gateway`, assembles a deterministic ext4 rootfs with
dm-verity, copies the boot artifacts to `tee/image/out/`, and writes the expected
measurement to `tee/measurements/<commit>.json`. Edit
`tee/config/tee-gateway.toml` `[reproducible_build]` to match (or have CI fill it
from the measurement JSON), since those values are published in the bundle.

### 2. Launch on a bare-metal EPYC host

```bash
sudo ART=tee/image/out tee/host/launch.sh
```

The gateway obtains a Let's Encrypt cert for `domain` (set
`acme_staging = false` for the real cert), produces the attestation report, and
starts serving HTTPS on :443, proxying to loopback `zebrad`.

### 3. Verify from anywhere

```bash
tee-verifier \
  --host zebra.example.com \
  --ark-file tee/amd-roots/milan.pem \
  --measurements-file tee/measurements/<commit>.json
```

Exit code `0` and all `PASS` means: the live TLS cert was generated inside an
AMD SEV-SNP enclave that is running this published image with request logging
disabled.

---

## Threat model (summary)

**Trusted:** AMD silicon + SEV firmware (root of trust); the published source and
its reproducible build; the verifier's pinned ARK.

**Untrusted:** the host OS / hypervisor / cloud operator, the physical machine
owner, the network. SEV-SNP encrypts and integrity-protects guest memory against
all of these; the attestation report proves what booted.

**What is proven:** code identity (measurement), cert-key origin (report_data),
and policy (debug/migration disabled). Because the no-logging configuration is
inside the measured image, "does not log requests" is auditable from the same
source that produces the measurement.

**Out of scope / residual:** the chain data Zebra serves is public; SEV-SNP does
not defend against bugs in the measured code itself (hence reproducible builds +
open source review); availability/DoS is not a confidentiality property; a
malicious host can refuse to run or can power off the guest (it cannot read it).

## Reproducible builds

The first cut is *pinned-deterministic*: pinned base images/toolchain, locked
Cargo deps, deterministic ext4 (fixed UUID/hash-seed) and dm-verity, and a
committed measurement. The tracked follow-up is **StageX** — a full-source
bootstrapped, hermetic, bit-for-bit toolchain — so independent rebuilders
reproduce the identical OVMF/kernel/initrd and therefore the identical
measurement from source alone. See `tee/STAGEX.md`.

## initramfs

`build-image.sh` expects a small verity-aware initramfs that: loads `dm-verity`
using `verity.roothash=` from the (measured) cmdline, mounts the verified rootfs
read-only, and `switch_root`s into `/init`. Keeping the rootfs behind dm-verity
means runtime tampering is both detected (verity) and would change the attested
measurement (the root hash is on the measured cmdline).
