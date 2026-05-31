//! In-enclave SEV-SNP report generation (feature `guest`).
//!
//! This module runs *inside* the confidential guest. It asks the AMD Secure
//! Processor (via `/dev/sev-guest`, wrapped by the `sev` crate) for a signed
//! attestation report whose `REPORT_DATA` binds the gateway's TLS public key to
//! this specific, measured guest.
//!
//! The raw report bytes are produced with `bincode` so the verifier (which pins
//! the same `sev` crate version) can deserialize and signature-check them. The
//! method names here track the pinned `sev` crate version and are validated when
//! building with `--features guest` on the target host.

use crate::{report_data_for_spki, Error};
use sev::firmware::guest::{AttestationReport, Firmware};

/// A live handle to the SEV-SNP guest firmware device.
pub struct SnpAttester {
    firmware: Firmware,
    vmpl: u32,
}

impl SnpAttester {
    /// Open `/dev/sev-guest`. Fails outside a real SEV-SNP guest.
    pub fn open() -> Result<Self, Error> {
        let firmware = Firmware::open().map_err(|e| Error::Sev(e.to_string()))?;
        Self::open_with(firmware, 0)
    }

    /// Open `/dev/sev-guest` and request reports at the given VMPL.
    pub fn open_at_vmpl(vmpl: u32) -> Result<Self, Error> {
        let firmware = Firmware::open().map_err(|e| Error::Sev(e.to_string()))?;
        Self::open_with(firmware, vmpl)
    }

    /// Construct from an already-open firmware handle and a VMPL.
    pub fn open_with(firmware: Firmware, vmpl: u32) -> Result<Self, Error> {
        Ok(Self { firmware, vmpl })
    }

    /// Request a fresh attestation report bound to `spki_der`.
    ///
    /// Returns the typed report plus its canonical serialized bytes.
    pub fn report_for_spki(&mut self, spki_der: &[u8]) -> Result<RawReport, Error> {
        let report_data = report_data_for_spki(spki_der);

        let report = self
            .firmware
            .get_report(None, Some(report_data), Some(self.vmpl))
            .map_err(|e| Error::Sev(e.to_string()))?;

        // Defense-in-depth: confirm the firmware actually embedded our binding.
        if report.report_data != report_data {
            return Err(Error::Check(
                "SEV firmware returned a report whose REPORT_DATA does not match the bound key"
                    .into(),
            ));
        }

        let bytes = bincode::serialize(&report)
            .map_err(|e| Error::Encoding(format!("could not serialize report: {e}")))?;

        Ok(RawReport { report, bytes })
    }
}

/// A SEV-SNP attestation report together with its serialized form.
pub struct RawReport {
    /// The typed report (e.g. for reading `measurement`).
    pub report: AttestationReport,
    /// Canonical serialized bytes for transport in the bundle.
    pub bytes: Vec<u8>,
}

impl RawReport {
    /// Lowercase hex of the 48-byte launch measurement.
    pub fn measurement_hex(&self) -> String {
        hex::encode(self.report.measurement)
    }
}
