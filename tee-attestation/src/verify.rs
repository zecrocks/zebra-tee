//! Client-side verification of an [`AttestationBundle`] (feature `verify`).
//!
//! This is what "anyone connecting" runs. Given the bundle and the TLS leaf
//! certificate actually observed on the live connection, it checks the full
//! chain of trust:
//!
//! 1. The AMD certificate chain: pinned ARK -> ASK -> VCEK.
//! 2. The attestation report is signed by that VCEK.
//! 3. The report's `REPORT_DATA` equals `SHA-512(SPKI)` of the *served* cert
//!    (binds the live TLS key to the enclave).
//! 4. The report's `MEASUREMENT` equals the expected, reproducible measurement
//!    (binds the running code to published, auditable source).
//! 5. Guest policy is sane (debug disabled).
//!
//! The AMD chain and report-signature math are delegated to the `sev` crate's
//! `Verifiable` implementations rather than reimplemented here.

use base64::Engine;
use sev::certs::snp::{ca, Certificate, Chain, Verifiable};
use sev::firmware::guest::AttestationReport;

use crate::{report_data_for_cert, AttestationBundle, Error};

/// The outcome of verifying a bundle: a list of named checks and their results.
#[derive(Debug, Clone)]
pub struct VerificationReport {
    /// Each performed check and whether it passed.
    pub checks: Vec<Check>,
}

/// A single named verification check.
#[derive(Debug, Clone)]
pub struct Check {
    /// Human-readable name of the check.
    pub name: &'static str,
    /// Whether the check passed.
    pub passed: bool,
    /// Detail / failure reason.
    pub detail: String,
}

impl VerificationReport {
    /// True only if every check passed.
    pub fn ok(&self) -> bool {
        self.checks.iter().all(|c| c.passed)
    }
}

/// Inputs the verifier compares the bundle against.
pub struct ExpectedValues<'a> {
    /// The DER of the TLS leaf certificate observed on the live connection.
    pub served_cert_der: &'a [u8],
    /// The expected launch measurement (48 bytes), from the reproducible build.
    pub expected_measurement: [u8; 48],
    /// PEM of the pinned AMD root key (ARK) for this product line.
    pub pinned_ark_pem: &'a str,
}

/// Verify a bundle against the expected values. Never panics; failures are
/// recorded as failed [`Check`]s.
// The `check!` macro wraps each check body in an immediately-invoked closure so
// `?` can be used inside it; that is intentional, not redundant.
#[allow(clippy::redundant_closure_call)]
pub fn verify_bundle(
    bundle: &AttestationBundle,
    expected: &ExpectedValues<'_>,
) -> VerificationReport {
    let mut checks = Vec::new();

    macro_rules! check {
        ($name:expr, $body:expr) => {{
            let res: Result<String, Error> = (|| $body)();
            match res {
                Ok(detail) => checks.push(Check {
                    name: $name,
                    passed: true,
                    detail,
                }),
                Err(e) => checks.push(Check {
                    name: $name,
                    passed: false,
                    detail: e.to_string(),
                }),
            }
        }};
    }

    // Parse the report up front; if this fails, most checks can't run.
    let report: Result<AttestationReport, Error> = base64::engine::general_purpose::STANDARD
        .decode(bundle.report_b64.as_bytes())
        .map_err(|e| Error::Encoding(e.to_string()))
        .and_then(|raw| {
            bincode::deserialize(&raw).map_err(|e| Error::Encoding(e.to_string()))
        });

    check!("report decodes", {
        report
            .as_ref()
            .map(|_| "attestation report parsed".to_string())
            .map_err(|e| Error::Encoding(e.to_string()))
    });

    // 1 + 2. AMD chain and report signature.
    check!("amd chain + report signature", {
        let report = report
            .as_ref()
            .map_err(|e| Error::Sev(e.to_string()))?;

        let ark = Certificate::from_pem(expected.pinned_ark_pem.as_bytes())
            .map_err(|e| Error::Sev(format!("pinned ARK: {e}")))?;
        let ask = Certificate::from_pem(bundle.ask_pem.as_bytes())
            .map_err(|e| Error::Sev(format!("ASK: {e}")))?;
        let vcek = Certificate::from_pem(bundle.vcek_pem.as_bytes())
            .map_err(|e| Error::Sev(format!("VCEK: {e}")))?;

        // Confirm the bundle's ARK matches the independently pinned ARK before
        // trusting anything else in the bundle.
        let bundle_ark = Certificate::from_pem(bundle.ark_pem.as_bytes())
            .map_err(|e| Error::Sev(format!("bundle ARK: {e}")))?;
        if bundle_ark.public_key_sec1() != ark.public_key_sec1() {
            return Err(Error::Check(
                "bundle ARK does not match the pinned AMD root key".into(),
            ));
        }

        let chain = Chain {
            ca: ca::Chain { ark, ask },
            vek: vcek,
        };

        // Verifies ARK->ASK->VCEK *and* that the VCEK signs this report.
        (&chain, report)
            .verify()
            .map_err(|e| Error::Sev(format!("AMD chain / report signature: {e}")))?;

        Ok("ARK->ASK->VCEK verified and report signature valid".to_string())
    });

    // 3. REPORT_DATA binds the *served* TLS key.
    check!("report_data binds served TLS cert", {
        let report = report
            .as_ref()
            .map_err(|e| Error::Sev(e.to_string()))?;
        let expected_rd = report_data_for_cert(expected.served_cert_der)?;
        if report.report_data == expected_rd {
            Ok("REPORT_DATA == SHA-512(SPKI of served certificate)".to_string())
        } else {
            Err(Error::Check(
                "REPORT_DATA does not match the served TLS certificate's key \
                 (cert was not generated in this enclave, or a different cert is being served)"
                    .into(),
            ))
        }
    });

    // 4. Measurement binds the running code.
    check!("measurement matches reproducible build", {
        let report = report
            .as_ref()
            .map_err(|e| Error::Sev(e.to_string()))?;
        if report.measurement == expected.expected_measurement {
            Ok(format!(
                "measurement == expected {}",
                hex::encode(expected.expected_measurement)
            ))
        } else {
            Err(Error::Check(format!(
                "measurement {} != expected {} (running code is not the published image)",
                hex::encode(report.measurement),
                hex::encode(expected.expected_measurement)
            )))
        }
    });

    // 5. Policy sanity: debug must be disabled or memory could be inspected.
    check!("guest policy: debug disabled", {
        let report = report
            .as_ref()
            .map_err(|e| Error::Sev(e.to_string()))?;
        // If debugging is allowed, the hypervisor can inspect guest memory and
        // the confidentiality guarantee is void.
        if report.policy.debug_allowed() == 0 {
            Ok("debug not allowed by guest policy".to_string())
        } else {
            Err(Error::Check("guest policy permits debugging".into()))
        }
    });

    VerificationReport { checks }
}
