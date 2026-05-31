//! `tee-verifier`: proves a Zebra TEE endpoint is genuine.
//!
//! Given a hostname, it:
//! 1. Opens a real TLS connection (validated against the public WebPKI roots, so
//!    the Let's Encrypt certificate is genuinely trusted) and captures the exact
//!    leaf certificate served on that connection.
//! 2. Fetches the attestation bundle from `/.well-known/tee/attestation` over the
//!    same connection.
//! 3. Verifies the AMD chain + report signature, that the report binds the served
//!    cert's key, and that the measurement matches the expected reproducible build.
//!
//! Exit code 0 means every check passed.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use rustls::pki_types::ServerName;
use rustls::RootCertStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use tee_attestation::verify::{verify_bundle, ExpectedValues};
use tee_attestation::{AttestationBundle, WELL_KNOWN_PATH};

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("network/tls error: {0}")]
    Net(String),
    #[error("input error: {0}")]
    Input(String),
    #[error("protocol error: {0}")]
    Protocol(String),
}

/// Verify that a Zebra RPC endpoint runs inside an attested SEV-SNP TEE.
#[derive(Parser, Debug)]
#[command(name = "tee-verifier", version)]
struct Cli {
    /// Hostname of the Zebra TEE endpoint (must match its certificate).
    #[arg(long)]
    host: String,

    /// TLS port.
    #[arg(long, default_value_t = 443)]
    port: u16,

    /// Expected launch measurement (96 hex chars / 48 bytes).
    ///
    /// Either this or `--measurements-file` must be provided.
    #[arg(long)]
    expected_measurement: Option<String>,

    /// Path to a measurements JSON file containing `{ "measurement_hex": "..." }`.
    #[arg(long)]
    measurements_file: Option<PathBuf>,

    /// PEM file of the pinned AMD root key (ARK) for this CPU product line.
    #[arg(long)]
    ark_file: PathBuf,
}

#[tokio::main]
async fn main() {
    match run().await {
        Ok(true) => std::process::exit(0),
        Ok(false) => std::process::exit(2),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(3);
        }
    }
}

async fn run() -> Result<bool, Error> {
    let cli = Cli::parse();

    let expected_measurement = resolve_expected_measurement(&cli)?;
    let pinned_ark_pem = std::fs::read_to_string(&cli.ark_file)
        .map_err(|e| Error::Input(format!("reading ARK file: {e}")))?;

    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| Error::Net("could not install rustls crypto provider".into()))?;

    let (served_cert_der, bundle) = fetch(&cli.host, cli.port).await?;

    let expected = ExpectedValues {
        served_cert_der: &served_cert_der,
        expected_measurement,
        pinned_ark_pem: &pinned_ark_pem,
    };
    let report = verify_bundle(&bundle, &expected);

    println!("Verifying {}:{}", cli.host, cli.port);
    for check in &report.checks {
        let mark = if check.passed { "PASS" } else { "FAIL" };
        println!("  [{mark}] {} — {}", check.name, check.detail);
    }
    let ok = report.ok();
    println!(
        "\nResult: {}",
        if ok {
            "VERIFIED — this endpoint runs the published code in an AMD SEV-SNP TEE, \
             and its TLS certificate was generated inside that enclave."
        } else {
            "FAILED — do NOT trust this endpoint's TEE claims."
        }
    );
    Ok(ok)
}

fn resolve_expected_measurement(cli: &Cli) -> Result<[u8; 48], Error> {
    let hex_str = if let Some(h) = &cli.expected_measurement {
        h.clone()
    } else if let Some(path) = &cli.measurements_file {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::Input(format!("reading measurements file: {e}")))?;
        let v: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| Error::Input(e.to_string()))?;
        v.get("measurement_hex")
            .and_then(|m| m.as_str())
            .ok_or_else(|| Error::Input("measurements file missing measurement_hex".into()))?
            .to_string()
    } else {
        return Err(Error::Input(
            "provide --expected-measurement or --measurements-file".into(),
        ));
    };

    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| Error::Input(format!("measurement not hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| Error::Input("measurement must be 48 bytes (96 hex chars)".into()))
}

/// Open a WebPKI-validated TLS connection, capture the served leaf certificate,
/// and fetch the attestation bundle over the same connection.
async fn fetch(host: &str, port: u16) -> Result<(Vec<u8>, AttestationBundle), Error> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));

    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| Error::Input(format!("invalid hostname: {host}")))?;

    let tcp = TcpStream::connect((host, port))
        .await
        .map_err(|e| Error::Net(format!("connect: {e}")))?;
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| Error::Net(format!("tls handshake (cert not publicly trusted?): {e}")))?;

    // Capture the exact leaf certificate served on this connection. This is what
    // the attestation must bind — it defeats relaying a valid bundle in front of
    // a different certificate.
    let served_cert_der = {
        let (_io, conn) = tls.get_ref();
        conn.peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref().to_vec())
            .ok_or_else(|| Error::Protocol("no peer certificate".into()))?
    };

    let request = format!(
        "GET {WELL_KNOWN_PATH} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes())
        .await
        .map_err(|e| Error::Net(format!("send request: {e}")))?;

    let mut raw = Vec::new();
    tls.read_to_end(&mut raw)
        .await
        .map_err(|e| Error::Net(format!("read response: {e}")))?;

    let body = http_body(&raw)?;
    let bundle: AttestationBundle =
        serde_json::from_slice(body).map_err(|e| Error::Protocol(format!("bundle JSON: {e}")))?;

    Ok((served_cert_der, bundle))
}

/// Split an HTTP/1.1 response into its body (after the blank line). Assumes the
/// gateway sends a Content-Length body (it does — `Full<Bytes>`).
fn http_body(raw: &[u8]) -> Result<&[u8], Error> {
    let sep = b"\r\n\r\n";
    let pos = raw
        .windows(sep.len())
        .position(|w| w == sep)
        .ok_or_else(|| Error::Protocol("malformed HTTP response".into()))?;
    let header = std::str::from_utf8(&raw[..pos]).unwrap_or("");
    let status_ok = header
        .lines()
        .next()
        .map(|l| l.contains(" 200"))
        .unwrap_or(false);
    if !status_ok {
        return Err(Error::Protocol(format!(
            "attestation endpoint returned non-200: {}",
            header.lines().next().unwrap_or("")
        )));
    }
    Ok(&raw[pos + sep.len()..])
}
