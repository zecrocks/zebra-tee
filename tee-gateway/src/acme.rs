//! In-enclave Let's Encrypt certificate acquisition via ACME (HTTP-01).
//!
//! The TLS private key is generated *inside the enclave* with `rcgen` and never
//! leaves it. We drive the ACME order with `instant-acme`, answering the HTTP-01
//! challenge from a tiny responder on port 80. The resulting leaf certificate's
//! public key is what gets bound into the SEV-SNP attestation report.
//!
//! API note: `instant-acme`/`rcgen` are pinned in `Cargo.toml`; method names
//! track those pinned versions.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus,
};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::Error;

/// A freshly issued certificate plus its in-enclave private key.
#[derive(Clone)]
pub struct CertifiedKeyPem {
    /// PEM-encoded certificate chain (leaf first).
    pub cert_chain_pem: String,
    /// PEM-encoded PKCS#8 private key (never leaves the enclave).
    pub private_key_pem: String,
    /// DER of the leaf certificate (for SPKI / report-data binding).
    pub leaf_cert_der: Vec<u8>,
}

/// Shared map of ACME HTTP-01 `token -> key authorization`.
#[derive(Clone, Default)]
pub struct Http01Responder {
    tokens: Arc<Mutex<HashMap<String, String>>>,
}

impl Http01Responder {
    /// Spawn the HTTP-01 challenge responder on `addr`. Runs for the process
    /// lifetime; it only ever answers `/.well-known/acme-challenge/*`.
    pub async fn spawn(&self, addr: SocketAddr) -> Result<(), Error> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| Error::Acme(format!("bind ACME http {addr}: {e}")))?;
        let tokens = self.tokens.clone();

        tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(?e, "acme http accept failed");
                        continue;
                    }
                };
                let tokens = tokens.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let tokens = tokens.clone();
                        async move {
                            let resp = handle_challenge(req, &tokens).await;
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service)
                        .await;
                });
            }
        });

        Ok(())
    }

    async fn set(&self, token: String, key_auth: String) {
        self.tokens.lock().await.insert(token, key_auth);
    }
}

async fn handle_challenge(
    req: Request<hyper::body::Incoming>,
    tokens: &Arc<Mutex<HashMap<String, String>>>,
) -> Response<Full<Bytes>> {
    const PREFIX: &str = "/.well-known/acme-challenge/";
    let path = req.uri().path();
    if let Some(token) = path.strip_prefix(PREFIX) {
        if let Some(key_auth) = tokens.lock().await.get(token) {
            return Response::new(Full::new(Bytes::from(key_auth.clone())));
        }
    }
    let mut resp = Response::new(Full::new(Bytes::new()));
    *resp.status_mut() = StatusCode::NOT_FOUND;
    resp
}

/// Obtain (or renew) a certificate for `domain` using HTTP-01.
pub async fn obtain_certificate(
    domain: &str,
    contact_email: &str,
    staging: bool,
    responder: &Http01Responder,
) -> Result<CertifiedKeyPem, Error> {
    let directory = if staging {
        LetsEncrypt::Staging.url()
    } else {
        LetsEncrypt::Production.url()
    };
    info!(domain, staging, "requesting certificate via ACME HTTP-01");

    let contact = format!("mailto:{contact_email}");
    let (account, _credentials) = Account::create(
        &NewAccount {
            contact: &[contact.as_str()],
            terms_of_service_agreed: true,
            only_return_existing: false,
        },
        directory,
        None,
    )
    .await
    .map_err(|e| Error::Acme(format!("create account: {e}")))?;

    let mut order = account
        .new_order(&NewOrder {
            identifiers: &[Identifier::Dns(domain.to_string())],
        })
        .await
        .map_err(|e| Error::Acme(format!("new order: {e}")))?;

    let authorizations = order
        .authorizations()
        .await
        .map_err(|e| Error::Acme(format!("authorizations: {e}")))?;

    let mut challenge_urls = Vec::new();
    for authz in &authorizations {
        match authz.status {
            AuthorizationStatus::Pending => {}
            AuthorizationStatus::Valid => continue,
            other => return Err(Error::Acme(format!("unexpected authz status: {other:?}"))),
        }

        let challenge = authz
            .challenges
            .iter()
            .find(|c| c.r#type == ChallengeType::Http01)
            .ok_or_else(|| Error::Acme("no http-01 challenge offered".into()))?;

        let key_auth = order.key_authorization(challenge);
        responder
            .set(challenge.token.clone(), key_auth.as_str().to_string())
            .await;
        challenge_urls.push(challenge.url.clone());
    }

    for url in &challenge_urls {
        order
            .set_challenge_ready(url)
            .await
            .map_err(|e| Error::Acme(format!("set challenge ready: {e}")))?;
    }

    // Poll until the order is Ready (validated) or fails.
    let mut delay = Duration::from_millis(500);
    let mut attempts = 0u32;
    loop {
        tokio::time::sleep(delay).await;
        let state = order
            .refresh()
            .await
            .map_err(|e| Error::Acme(format!("refresh order: {e}")))?;
        match state.status {
            OrderStatus::Ready => break,
            OrderStatus::Invalid => {
                return Err(Error::Acme("order became invalid during validation".into()))
            }
            _ => {
                attempts += 1;
                if attempts > 15 {
                    return Err(Error::Acme("order did not become ready in time".into()));
                }
                delay = (delay * 2).min(Duration::from_secs(10));
            }
        }
    }

    // Generate the in-enclave key + CSR and finalize.
    let key_pair = rcgen::KeyPair::generate()
        .map_err(|e| Error::Acme(format!("generate key: {e}")))?;
    let params = rcgen::CertificateParams::new(vec![domain.to_string()])
        .map_err(|e| Error::Acme(format!("cert params: {e}")))?;
    let csr = params
        .serialize_request(&key_pair)
        .map_err(|e| Error::Acme(format!("serialize csr: {e}")))?;

    order
        .finalize(csr.der())
        .await
        .map_err(|e| Error::Acme(format!("finalize: {e}")))?;

    // Retrieve the issued chain.
    let cert_chain_pem = loop {
        match order
            .certificate()
            .await
            .map_err(|e| Error::Acme(format!("download certificate: {e}")))?
        {
            Some(pem) => break pem,
            None => tokio::time::sleep(Duration::from_secs(1)).await,
        }
    };

    let private_key_pem = key_pair.serialize_pem();
    let leaf_cert_der = first_cert_der(&cert_chain_pem)?;

    info!(domain, "certificate issued in enclave");
    Ok(CertifiedKeyPem {
        cert_chain_pem,
        private_key_pem,
        leaf_cert_der,
    })
}

/// Parse the first (leaf) certificate from a PEM chain into DER.
fn first_cert_der(pem: &str) -> Result<Vec<u8>, Error> {
    let mut reader = std::io::BufReader::new(pem.as_bytes());
    let first = rustls_pemfile::certs(&mut reader)
        .next()
        .ok_or_else(|| Error::Acme("no certificate in issued chain".into()))?
        .map_err(|e| Error::Acme(format!("parse issued cert: {e}")))?;
    Ok(first.to_vec())
}
