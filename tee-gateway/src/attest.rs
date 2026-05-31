//! Assemble the published [`AttestationBundle`] from an in-enclave SEV-SNP report
//! plus the AMD VCEK/ASK/ARK certificate chain (feature `guest`).
//!
//! Flow:
//! 1. Bind the leaf TLS key by requesting a report with
//!    `REPORT_DATA = SHA-512(SPKI)`.
//! 2. Fetch the chip-specific VCEK and the AMD cert chain (ASK+ARK) from the AMD
//!    Key Distribution Service (KDS), keyed by the report's chip id + reported TCB.
//! 3. Package everything into an [`AttestationBundle`] for `/.well-known/tee/...`.

use base64::Engine;
use tee_attestation::{
    guest::SnpAttester, spki_der_from_cert, AttestationBundle, ReproducibleBuild, BUNDLE_VERSION,
    REPORT_DATA_ALGO,
};
use tracing::info;

use crate::Error;

const KDS_BASE: &str = "https://kdsintf.amd.com/vcek/v1";

/// Build the attestation bundle binding `leaf_cert_der` to this enclave.
pub async fn build_bundle(
    amd_product: &str,
    vmpl: u32,
    leaf_cert_der: &[u8],
    tls_cert_pem: &str,
    reproducible_build: ReproducibleBuild,
) -> Result<AttestationBundle, Error> {
    let spki = spki_der_from_cert(leaf_cert_der).map_err(|e| Error::Attest(e.to_string()))?;

    let mut attester =
        SnpAttester::open_at_vmpl(vmpl).map_err(|e| Error::Attest(e.to_string()))?;

    let raw = attester
        .report_for_spki(&spki)
        .map_err(|e| Error::Attest(e.to_string()))?;

    let report = &raw.report;
    let chip_id_hex = hex::encode(report.chip_id);
    let tcb = report.reported_tcb;

    info!(measurement = %raw.measurement_hex(), "obtained SEV-SNP report");

    let client = reqwest::Client::builder()
        .build()
        .map_err(|e| Error::Attest(format!("http client: {e}")))?;

    // AMD cert chain: ASK then ARK, PEM.
    let chain_url = format!("{KDS_BASE}/{amd_product}/cert_chain");
    let chain_pem = client
        .get(&chain_url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| Error::Attest(format!("KDS cert_chain: {e}")))?
        .text()
        .await
        .map_err(|e| Error::Attest(format!("KDS cert_chain body: {e}")))?;
    let (ask_pem, ark_pem) = split_two_pems(&chain_pem)?;

    // Chip-specific VCEK (DER), keyed by reported TCB SPLs.
    let vcek_url = format!(
        "{KDS_BASE}/{amd_product}/{chip_id_hex}?blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
        tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode
    );
    let vcek_der = client
        .get(&vcek_url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| Error::Attest(format!("KDS vcek: {e}")))?
        .bytes()
        .await
        .map_err(|e| Error::Attest(format!("KDS vcek body: {e}")))?;
    let vcek_pem = der_to_pem(&vcek_der, "CERTIFICATE");

    Ok(AttestationBundle {
        version: BUNDLE_VERSION,
        report_b64: base64::engine::general_purpose::STANDARD.encode(&raw.bytes),
        vcek_pem,
        ask_pem,
        ark_pem,
        tls_cert_pem: tls_cert_pem.to_string(),
        report_data_algo: REPORT_DATA_ALGO.to_string(),
        measurement_hex: raw.measurement_hex(),
        reproducible_build,
    })
}

/// Split a PEM blob containing exactly two certificates into `(first, second)`.
fn split_two_pems(pem: &str) -> Result<(String, String), Error> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    for line in pem.lines() {
        if line.contains(BEGIN) && !current.trim().is_empty() {
            parts.push(std::mem::take(&mut current));
        }
        current.push_str(line);
        current.push('\n');
    }
    if !current.trim().is_empty() {
        parts.push(current);
    }
    if parts.len() < 2 {
        return Err(Error::Attest(format!(
            "expected 2 certs in KDS cert_chain, found {}",
            parts.len()
        )));
    }
    Ok((parts[0].clone(), parts[1].clone()))
}

/// Wrap raw DER bytes in a PEM armor.
fn der_to_pem(der: &[u8], label: &str) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_to_pem_roundtrips() {
        let der = [0u8, 1, 2, 3, 250, 251, 252, 253, 254, 255];
        let pem = der_to_pem(&der, "CERTIFICATE");
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(pem.trim_end().ends_with("-----END CERTIFICATE-----"));

        // Strip armor + decode -> original bytes.
        let body: String = pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let back = base64::engine::general_purpose::STANDARD
            .decode(body.as_bytes())
            .unwrap();
        assert_eq!(back, der);
    }

    #[test]
    fn split_two_pems_separates_chain() {
        let pem = "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n\
                   -----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n";
        let (ask, ark) = split_two_pems(pem).unwrap();
        assert!(ask.contains("AAA"));
        assert!(ark.contains("BBB"));
        assert!(!ask.contains("BBB"));
    }

    #[test]
    fn split_two_pems_rejects_single() {
        let pem = "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n";
        assert!(split_two_pems(pem).is_err());
    }
}
