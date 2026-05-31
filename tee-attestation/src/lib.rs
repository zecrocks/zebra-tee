//! Shared types and helpers for AMD SEV-SNP attestation of a Zebra TEE node.
//!
//! This crate defines the on-the-wire [`AttestationBundle`] that the in-enclave
//! gateway publishes at `/.well-known/tee/attestation`, plus the canonical rule
//! for binding the TLS certificate to the enclave: the SEV-SNP report's 64-byte
//! `REPORT_DATA` field is the SHA-512 of the certificate's `SubjectPublicKeyInfo`
//! (SPKI). A verifier that observes the live TLS certificate can recompute this
//! value and confirm it matches the AMD-signed report.
//!
//! The pure types and the [`report_data_for_spki`] rule are always available.
//! Hardware-touching code (requesting a report, verifying the AMD chain) lives
//! behind the `guest` and `verify` cargo features respectively, so the bundle
//! format and binding logic can be built and unit-tested anywhere.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

#[cfg(feature = "guest")]
pub mod guest;

#[cfg(feature = "verify")]
pub mod verify;

/// Errors produced by this crate.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Failed to parse an X.509 certificate.
    #[error("could not parse certificate: {0}")]
    Certificate(String),

    /// The attestation report or a certificate could not be (de)serialized.
    #[error("encoding error: {0}")]
    Encoding(String),

    /// A binding/verification check failed.
    #[error("attestation check failed: {0}")]
    Check(String),

    /// An error talking to the SEV guest device or AMD certificate chain.
    #[error("sev error: {0}")]
    Sev(String),
}

/// The reproducible-build inputs that determine the SEV-SNP launch measurement.
///
/// A verifier recomputes the expected measurement from these inputs (using
/// `sev-snp-measure`) and compares it to the `measurement` reported in the
/// AMD-signed attestation report. Publishing these alongside the source commit
/// is what lets anyone confirm the *exact open-source code* is running.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproducibleBuild {
    /// SHA-384 (hex) of the guest firmware (OVMF) blob.
    pub ovmf_sha384: String,
    /// SHA-384 (hex) of the guest kernel image.
    pub kernel_sha384: String,
    /// SHA-384 (hex) of the initrd.
    pub initrd_sha384: String,
    /// The exact kernel command line measured at launch.
    pub cmdline: String,
    /// QEMU vCPU type used for measurement (e.g. `EPYC-v4`).
    pub vcpu_type: String,
    /// Number of vCPUs the measurement was computed for.
    pub vcpu_count: u32,
    /// Git commit of the `zebra-tee` source the image was built from.
    pub source_commit: String,
    /// Digest of the reproducible OCI/image artifact, if applicable.
    pub image_digest: String,
}

/// The attestation bundle served by the gateway and consumed by the verifier.
///
/// Every field is self-describing so the bundle can be archived and verified
/// offline against a saved copy of the served TLS certificate.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttestationBundle {
    /// Bundle format version.
    pub version: u32,

    /// Base64-encoded raw SEV-SNP `AttestationReport` (1184 bytes).
    pub report_b64: String,

    /// PEM-encoded VCEK leaf certificate (chip + TCB specific).
    pub vcek_pem: String,

    /// PEM-encoded AMD SEV intermediate (ASK) certificate.
    pub ask_pem: String,

    /// PEM-encoded AMD root (ARK) certificate. The verifier independently pins
    /// the expected ARK; this is included only for convenience/debugging.
    pub ark_pem: String,

    /// PEM-encoded TLS (leaf) certificate the report's `REPORT_DATA` is bound to.
    /// A verifier MUST also confirm this equals the certificate actually served
    /// on the live TLS connection.
    pub tls_cert_pem: String,

    /// Identifier of the algorithm used to derive `REPORT_DATA` from the cert.
    /// Currently always [`REPORT_DATA_ALGO`].
    pub report_data_algo: String,

    /// Lowercase hex of the report's 48-byte launch measurement, surfaced for
    /// convenience (authoritative value lives inside `report_b64`).
    pub measurement_hex: String,

    /// The reproducible-build inputs that should reproduce `measurement_hex`.
    pub reproducible_build: ReproducibleBuild,
}

/// Current bundle format version.
pub const BUNDLE_VERSION: u32 = 1;

/// The well-known path the gateway serves the bundle at.
pub const WELL_KNOWN_PATH: &str = "/.well-known/tee/attestation";

/// Identifier for the `REPORT_DATA` derivation rule used by [`report_data_for_spki`].
pub const REPORT_DATA_ALGO: &str = "sha512(spki_der)";

/// Compute the 64-byte SEV-SNP `REPORT_DATA` that binds a TLS key to the enclave.
///
/// The rule is `REPORT_DATA = SHA-512(SubjectPublicKeyInfo DER)`. SHA-512 is
/// exactly 64 bytes, matching the report field, and the SPKI uniquely identifies
/// the public key independent of certificate re-issuance details.
pub fn report_data_for_spki(spki_der: &[u8]) -> [u8; 64] {
    let digest = Sha512::digest(spki_der);
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

/// Extract the DER-encoded `SubjectPublicKeyInfo` from a DER X.509 certificate.
pub fn spki_der_from_cert(cert_der: &[u8]) -> Result<Vec<u8>, Error> {
    use x509_parser::prelude::*;

    let (_, cert) =
        X509Certificate::from_der(cert_der).map_err(|e| Error::Certificate(e.to_string()))?;
    Ok(cert
        .tbs_certificate
        .subject_pki
        .raw
        .to_vec())
}

/// Convenience: compute the bound `REPORT_DATA` directly from a DER certificate.
pub fn report_data_for_cert(cert_der: &[u8]) -> Result<[u8; 64], Error> {
    let spki = spki_der_from_cert(cert_der)?;
    Ok(report_data_for_spki(&spki))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_data_is_sha512_and_64_bytes() {
        let spki = b"example subject public key info";
        let rd = report_data_for_spki(spki);
        assert_eq!(rd.len(), 64);

        // Stable, recomputable digest (this is the contract the verifier relies on).
        let expected = sha2::Sha512::digest(spki);
        assert_eq!(&rd[..], &expected[..]);
    }

    #[test]
    fn report_data_changes_with_key() {
        let a = report_data_for_spki(b"key-a");
        let b = report_data_for_spki(b"key-b");
        assert_ne!(a, b);
    }

    #[test]
    fn bundle_roundtrips_through_json() {
        let bundle = AttestationBundle {
            version: BUNDLE_VERSION,
            report_b64: "AAAA".into(),
            vcek_pem: "-----BEGIN CERTIFICATE-----\n".into(),
            ask_pem: "-----BEGIN CERTIFICATE-----\n".into(),
            ark_pem: "-----BEGIN CERTIFICATE-----\n".into(),
            tls_cert_pem: "-----BEGIN CERTIFICATE-----\n".into(),
            report_data_algo: REPORT_DATA_ALGO.into(),
            measurement_hex: "ab".repeat(48),
            reproducible_build: ReproducibleBuild {
                ovmf_sha384: "00".repeat(48),
                kernel_sha384: "11".repeat(48),
                initrd_sha384: "22".repeat(48),
                cmdline: "console=ttyS0 root=/dev/vda1 ro".into(),
                vcpu_type: "EPYC-v4".into(),
                vcpu_count: 4,
                source_commit: "deadbeef".into(),
                image_digest: "sha256:".to_string() + &"33".repeat(32),
            },
        };

        let json = serde_json::to_string(&bundle).unwrap();
        let back: AttestationBundle = serde_json::from_str(&json).unwrap();
        assert_eq!(back.measurement_hex, bundle.measurement_hex);
        assert_eq!(back.report_data_algo, REPORT_DATA_ALGO);
    }
}
