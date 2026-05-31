//! Gateway configuration.
//!
//! Values are loaded from a TOML file baked into the measured image (so the
//! configuration itself is attested) and may be overridden by CLI flags/env.

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Top-level gateway configuration.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Public DNS name the Let's Encrypt certificate is issued for.
    pub domain: String,

    /// Contact email for the ACME account (Let's Encrypt notifications).
    pub acme_contact_email: String,

    /// Use the Let's Encrypt staging directory instead of production.
    ///
    /// Staging has generous rate limits but issues certs from an untrusted root;
    /// use it for everything except the final production deployment.
    pub acme_staging: bool,

    /// Address to bind the public HTTPS endpoint on (typically `0.0.0.0:443`).
    pub https_listen_addr: SocketAddr,

    /// Address to bind the plain-HTTP ACME HTTP-01 challenge responder on
    /// (typically `0.0.0.0:80`). Only used during issuance/renewal.
    pub acme_http_listen_addr: SocketAddr,

    /// Upstream zebrad JSON-RPC address to reverse-proxy to (loopback only).
    pub upstream_rpc_addr: SocketAddr,

    /// Directory for the (sealed) ACME account + certificate cache.
    pub cache_dir: PathBuf,

    /// AMD CPU product line for VCEK/KDS lookups, e.g. `Milan` or `Genoa`.
    pub amd_product: String,

    /// VMPL the attestation report is requested at (0 = highest privilege).
    pub vmpl: u32,

    /// The reproducible-build metadata published in the attestation bundle.
    pub reproducible_build: ReproducibleBuildConfig,
}

/// Reproducible-build identifiers, mirrored into the attestation bundle so a
/// verifier can recompute the expected measurement.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct ReproducibleBuildConfig {
    /// SHA-384 (hex) of the OVMF firmware blob.
    pub ovmf_sha384: String,
    /// SHA-384 (hex) of the kernel image.
    pub kernel_sha384: String,
    /// SHA-384 (hex) of the initrd.
    pub initrd_sha384: String,
    /// Exact measured kernel command line.
    pub cmdline: String,
    /// QEMU vCPU type the measurement was computed for.
    pub vcpu_type: String,
    /// Number of vCPUs.
    pub vcpu_count: u32,
    /// Git commit of the source the image was built from.
    pub source_commit: String,
    /// Digest of the reproducible image artifact.
    pub image_digest: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            domain: "zebra.example.com".into(),
            acme_contact_email: "admin@example.com".into(),
            acme_staging: true,
            https_listen_addr: "0.0.0.0:443".parse().expect("valid addr"),
            acme_http_listen_addr: "0.0.0.0:80".parse().expect("valid addr"),
            upstream_rpc_addr: "127.0.0.1:8232".parse().expect("valid addr"),
            cache_dir: PathBuf::from("/var/lib/tee-gateway"),
            amd_product: "Milan".into(),
            vmpl: 0,
            reproducible_build: ReproducibleBuildConfig::default(),
        }
    }
}

impl Default for ReproducibleBuildConfig {
    fn default() -> Self {
        Self {
            ovmf_sha384: String::new(),
            kernel_sha384: String::new(),
            initrd_sha384: String::new(),
            cmdline: String::new(),
            vcpu_type: "EPYC-v4".into(),
            vcpu_count: 1,
            source_commit: String::new(),
            image_digest: String::new(),
        }
    }
}

impl Config {
    /// Load configuration from a TOML file.
    pub fn load(path: &std::path::Path) -> Result<Self, crate::Error> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| crate::Error::Config(format!("reading {}: {e}", path.display())))?;
        toml::from_str(&text).map_err(|e| crate::Error::Config(e.to_string()))
    }

    /// Convert the reproducible-build config into the attestation-bundle type.
    pub fn reproducible_build(&self) -> tee_attestation::ReproducibleBuild {
        let r = &self.reproducible_build;
        tee_attestation::ReproducibleBuild {
            ovmf_sha384: r.ovmf_sha384.clone(),
            kernel_sha384: r.kernel_sha384.clone(),
            initrd_sha384: r.initrd_sha384.clone(),
            cmdline: r.cmdline.clone(),
            vcpu_type: r.vcpu_type.clone(),
            vcpu_count: r.vcpu_count,
            source_commit: r.source_commit.clone(),
            image_digest: r.image_digest.clone(),
        }
    }
}
