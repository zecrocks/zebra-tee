//! `tee-gateway`: the in-enclave front door for a Zebra TEE node.
//!
//! Responsibilities:
//! - Obtain a Let's Encrypt certificate *inside* the enclave (private key never
//!   leaves), via ACME HTTP-01.
//! - Produce a SEV-SNP attestation report binding that certificate's key to this
//!   measured guest, and publish it at `/.well-known/tee/attestation`.
//! - Terminate TLS and reverse-proxy all other requests to the loopback zebrad
//!   JSON-RPC server, logging no request paths or bodies.
//!
//! See `tee/README.md` for the full threat model and operator runbook.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use tokio::sync::watch;
use tracing::{error, info};

mod acme;
mod config;
mod proxy;

#[cfg(feature = "guest")]
mod attest;

use config::Config;

/// Errors produced by the gateway.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Configuration error.
    #[error("config error: {0}")]
    Config(String),
    /// ACME / certificate error.
    #[error("acme error: {0}")]
    Acme(String),
    /// Attestation error.
    #[error("attestation error: {0}")]
    Attest(String),
    /// TLS setup error.
    #[error("tls error: {0}")]
    Tls(String),
    /// Proxy/server error.
    #[error("proxy error: {0}")]
    Proxy(String),
}

/// In-enclave TLS gateway and attestation service for Zebra.
#[derive(Parser, Debug)]
#[command(name = "tee-gateway", version)]
struct Cli {
    /// Path to the gateway TOML config.
    #[arg(long, env = "TEE_GATEWAY_CONFIG", default_value = "/etc/tee-gateway/config.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        error!("fatal: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Error> {
    // Logging: the gateway deliberately logs only lifecycle events, never request
    // paths or bodies. Default to `info`; never raise to per-request levels here.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // Install the rustls crypto provider (ring) once.
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| Error::Tls("could not install rustls crypto provider".into()))?;

    let cli = Cli::parse();
    let cfg = Config::load(&cli.config)?;
    info!(domain = %cfg.domain, "starting tee-gateway");

    // Start the ACME HTTP-01 responder before requesting a cert.
    let responder = acme::Http01Responder::default();
    responder.spawn(cfg.acme_http_listen_addr).await?;

    // Initial certificate issuance.
    let cert = acme::obtain_certificate(
        &cfg.domain,
        &cfg.acme_contact_email,
        cfg.acme_staging,
        &responder,
    )
    .await?;

    let server_config = build_server_config(&cert)?;
    let (tls_tx, tls_rx) = watch::channel(server_config);

    // Build the initial attestation bundle.
    let (bundle_tx, bundle_rx) = watch::channel(None);
    publish_bundle(&cfg, &cert, &bundle_tx).await;

    // Spawn the HTTPS proxy.
    let upstream = cfg.upstream_rpc_addr;
    let listen = cfg.https_listen_addr;
    let proxy_handle = tokio::spawn(async move {
        if let Err(e) = proxy::run(listen, upstream, tls_rx, bundle_rx).await {
            error!("proxy stopped: {e}");
        }
    });

    // Renewal loop: re-issue well before Let's Encrypt's 90-day expiry, then
    // refresh the TLS config and rebind the attestation report to the new key.
    let renew_cfg = cfg.clone();
    let renew_handle = tokio::spawn(async move {
        let interval = Duration::from_secs(60 * 24 * 60 * 60); // ~60 days
        loop {
            tokio::time::sleep(interval).await;
            info!("renewing certificate");
            match acme::obtain_certificate(
                &renew_cfg.domain,
                &renew_cfg.acme_contact_email,
                renew_cfg.acme_staging,
                &responder,
            )
            .await
            {
                Ok(new_cert) => match build_server_config(&new_cert) {
                    Ok(new_config) => {
                        let _ = tls_tx.send(new_config);
                        publish_bundle(&renew_cfg, &new_cert, &bundle_tx).await;
                        info!("certificate renewed and attestation rebound");
                    }
                    Err(e) => error!("renewal: bad cert: {e}"),
                },
                Err(e) => error!("renewal failed, will retry next cycle: {e}"),
            }
        }
    });

    tokio::select! {
        _ = proxy_handle => {}
        _ = renew_handle => {}
    }
    Ok(())
}

/// Build a single-certificate rustls `ServerConfig` from issued PEM material.
fn build_server_config(cert: &acme::CertifiedKeyPem) -> Result<Arc<ServerConfig>, Error> {
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert.cert_chain_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| Error::Tls(format!("parse cert chain: {e}")))?;
    if certs.is_empty() {
        return Err(Error::Tls("issued chain had no certificates".into()));
    }

    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut cert.private_key_pem.as_bytes())
            .map_err(|e| Error::Tls(format!("parse private key: {e}")))?
            .ok_or_else(|| Error::Tls("no private key found".into()))?;

    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| Error::Tls(format!("server config: {e}")))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Build and publish the attestation bundle for the current certificate.
///
/// With the `guest` feature this requests a real SEV-SNP report; without it
/// (host CI) it logs a warning and leaves the bundle unset.
async fn publish_bundle(
    cfg: &Config,
    cert: &acme::CertifiedKeyPem,
    bundle_tx: &watch::Sender<Option<Arc<tee_attestation::AttestationBundle>>>,
) {
    #[cfg(feature = "guest")]
    {
        match attest::build_bundle(
            &cfg.amd_product,
            cfg.vmpl,
            &cert.leaf_cert_der,
            &cert.cert_chain_pem,
            cfg.reproducible_build(),
        )
        .await
        {
            Ok(bundle) => {
                let _ = bundle_tx.send(Some(Arc::new(bundle)));
                info!("published attestation bundle");
            }
            Err(e) => error!("could not build attestation bundle: {e}"),
        }
    }

    #[cfg(not(feature = "guest"))]
    {
        let _ = (cfg, cert, bundle_tx);
        tracing::warn!("built without the `guest` feature: no SEV-SNP attestation is published");
    }
}
