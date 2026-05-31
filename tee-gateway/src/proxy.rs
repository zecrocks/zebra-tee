//! HTTPS reverse proxy with an attestation endpoint.
//!
//! Terminates TLS (using the in-enclave Let's Encrypt cert), serves the signed
//! attestation bundle at [`WELL_KNOWN_PATH`], and forwards every other request
//! verbatim to the loopback zebrad JSON-RPC server. The gateway itself logs no
//! request paths or bodies.

use std::net::SocketAddr;
use std::sync::Arc;

use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use tee_attestation::{AttestationBundle, WELL_KNOWN_PATH};

use crate::Error;

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type ProxyBody = BoxBody<Bytes, BoxError>;

/// Shared state for the proxy service.
#[derive(Clone)]
struct ProxyState {
    client: Client<HttpConnector, Incoming>,
    upstream: SocketAddr,
    bundle: watch::Receiver<Option<Arc<AttestationBundle>>>,
}

/// Run the HTTPS proxy until the process exits.
///
/// `tls` yields the current rustls `ServerConfig` (updated on cert renewal);
/// `bundle` yields the current attestation bundle (updated on cert/report change).
pub async fn run(
    listen_addr: SocketAddr,
    upstream: SocketAddr,
    mut tls: watch::Receiver<Arc<ServerConfig>>,
    bundle: watch::Receiver<Option<Arc<AttestationBundle>>>,
) -> Result<(), Error> {
    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| Error::Proxy(format!("bind {listen_addr}: {e}")))?;

    let client: Client<HttpConnector, Incoming> =
        Client::builder(TokioExecutor::new()).build_http();

    let state = ProxyState {
        client,
        upstream,
        bundle,
    };

    loop {
        let (tcp, _peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                warn!(?e, "tls accept failed");
                continue;
            }
        };

        // Use the latest cert (handles in-place renewal).
        let server_config = tls.borrow_and_update().clone();
        let acceptor = TlsAcceptor::from(server_config);
        let state = state.clone();

        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(tcp).await {
                Ok(s) => s,
                Err(e) => {
                    debug!(?e, "tls handshake failed");
                    return;
                }
            };
            let io = TokioIo::new(tls_stream);
            let service = service_fn(move |req| handle(req, state.clone()));
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await
            {
                debug!(?e, "connection error");
            }
        });
    }
}

async fn handle(
    req: Request<Incoming>,
    state: ProxyState,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    if req.method() == hyper::Method::GET && req.uri().path() == WELL_KNOWN_PATH {
        return Ok(serve_bundle(&state));
    }
    Ok(proxy_to_upstream(req, &state).await)
}

fn serve_bundle(state: &ProxyState) -> Response<ProxyBody> {
    let guard = state.bundle.borrow();
    match guard.as_ref() {
        Some(bundle) => match serde_json::to_vec(bundle.as_ref()) {
            Ok(json) => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .header("cache-control", "no-store")
                .body(full(json))
                .expect("valid response"),
            Err(_) => status(StatusCode::INTERNAL_SERVER_ERROR),
        },
        // Cert/report not ready yet.
        None => status(StatusCode::SERVICE_UNAVAILABLE),
    }
}

async fn proxy_to_upstream(req: Request<Incoming>, state: &ProxyState) -> Response<ProxyBody> {
    let (mut parts, body) = req.into_parts();

    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let uri = match format!("http://{}{}", state.upstream, path_and_query).parse() {
        Ok(u) => u,
        Err(_) => return status(StatusCode::BAD_GATEWAY),
    };
    parts.uri = uri;

    let upstream_req = Request::from_parts(parts, body);

    match state.client.request(upstream_req).await {
        Ok(resp) => {
            let (parts, body) = resp.into_parts();
            let body = body.map_err(|e| Box::new(e) as BoxError).boxed();
            Response::from_parts(parts, body)
        }
        Err(e) => {
            debug!(?e, "upstream request failed");
            status(StatusCode::BAD_GATEWAY)
        }
    }
}

fn full(bytes: impl Into<Bytes>) -> ProxyBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

fn status(code: StatusCode) -> Response<ProxyBody> {
    Response::builder()
        .status(code)
        .body(full(Bytes::new()))
        .expect("valid response")
}
