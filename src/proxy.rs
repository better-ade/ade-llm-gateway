//! Forwards one request to the upstream and streams the reply back, byte for byte. One new
//! connection per request, to the configured host only; no proxy variables, no redirects.

use std::sync::Arc;
use std::time::Duration;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::http1::{self, SendRequest};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::config::{AuthHeader, Scheme, Upstream};
use crate::errors::{self, ConnGuard, GwBody, Kind};
use crate::secret::{Cached, Secret};

/// Connect, TLS and the HTTP handshake together.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// The client's headers that go up, unchanged. Everything else stays behind: the client's
/// `x-api-key` and `Authorization` (the local token), cookies, and every hop-by-hop header.
const FORWARDED: &[&str] = &["content-type", "accept", "anthropic-version", "anthropic-beta", "user-agent"];

/// Upstream reply headers that never reach the client.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "set-cookie",
];

/// TLS against the bundled roots (webpki-roots), HTTP/1.1 only.
fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

pub fn tls_config() -> Result<Arc<ClientConfig>, rustls::Error> {
    // rustls 0.23.48 deprecates the ring provider because it has no post-quantum key exchange;
    // GW1 keeps ring (no C build of AWS-LC); see docs/notes/GW1.md.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

pub struct Proxy {
    pub upstream: Upstream,
    pub key: Cached,
    pub tls: TlsConnector,
}

type Sender = SendRequest<Full<Bytes>>;

impl Proxy {
    pub fn new(upstream: Upstream, tls: Arc<ClientConfig>) -> Proxy {
        let key = Cached::new(upstream.key.helper.clone(), upstream.key.cache);
        Proxy { upstream, key, tls: TlsConnector::from(tls) }
    }

    /// Sends the request up with the key from the helper. After a 401 the helper runs once more and
    /// the request is sent once more; that answer goes to the client, whatever it is.
    pub async fn forward(&self, uri: &Uri, headers: &HeaderMap, body: Bytes) -> Response<GwBody> {
        let path = match uri.query() {
            Some(q) => format!("{}{}?{q}", self.upstream.base_path, uri.path()),
            None => format!("{}{}", self.upstream.base_path, uri.path()),
        };
        let Ok((key, generation)) = self.key.get().await else {
            return errors::helper_failed("the upstream key command failed; check it runs and prints the key");
        };
        let first = self.send(&path, headers, &body, &key).await;
        drop(key);
        match first {
            Ok((resp, guard)) if resp.status() == StatusCode::UNAUTHORIZED => {
                drop(resp);
                drop(guard);
                let Ok((key, _)) = self.key.refresh_after_reject(generation).await else {
                    return errors::helper_failed("the upstream key command failed; check it runs and prints the key");
                };
                let again = self.send(&path, headers, &body, &key).await;
                drop(key);
                match again {
                    Ok((resp, guard)) => reply(resp, guard),
                    Err(()) => unreachable_upstream(),
                }
            }
            Ok((resp, guard)) => reply(resp, guard),
            Err(()) => unreachable_upstream(),
        }
    }

    async fn send(&self, path: &str, headers: &HeaderMap, body: &Bytes, key: &Secret) -> Result<(Response<Incoming>, ConnGuard), ()> {
        let mut req = Request::builder().method(Method::POST).uri(path).body(Full::new(body.clone())).map_err(|_| ())?;
        let h = req.headers_mut();
        h.insert(header::HOST, HeaderValue::from_str(&self.upstream.authority).map_err(|_| ())?);
        for name in FORWARDED {
            for v in headers.get_all(*name) {
                h.append(HeaderName::from_static(name), v.clone());
            }
        }
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
        let (name, mut value) = match self.upstream.auth {
            AuthHeader::XApiKey => (HeaderName::from_static("x-api-key"), HeaderValue::from_bytes(key.expose()).map_err(|_| ())?),
            AuthHeader::Bearer => {
                let mut v = Zeroizing::new(Vec::with_capacity(7 + key.expose().len()));
                v.extend_from_slice(b"Bearer ");
                v.extend_from_slice(key.expose());
                (header::AUTHORIZATION, HeaderValue::from_bytes(&v).map_err(|_| ())?)
            }
        };
        value.set_sensitive(true);
        h.insert(name, value);

        let (mut sender, guard) = tokio::time::timeout(CONNECT_TIMEOUT, self.connect()).await.map_err(|_| ())?.map_err(|_| ())?;
        let resp = sender.send_request(req).await.map_err(|_| ())?;
        Ok((resp, ConnGuard { _sender: sender, task: guard }))
    }

    async fn connect(&self) -> std::io::Result<(Sender, tokio::task::JoinHandle<()>)> {
        let up = &self.upstream;
        let tcp = TcpStream::connect((up.host.as_str(), up.port)).await?;
        tcp.set_nodelay(true)?;
        match up.scheme {
            Scheme::Https => {
                let tls = self.tls.connect(up.server_name.clone(), tcp).await?;
                let (sender, conn) = http1::handshake(TokioIo::new(tls)).await.map_err(std::io::Error::other)?;
                Ok((sender, tokio::spawn(async move {
                    let _ = conn.await;
                })))
            }
            Scheme::Http => {
                let (sender, conn) = http1::handshake(TokioIo::new(tcp)).await.map_err(std::io::Error::other)?;
                Ok((sender, tokio::spawn(async move {
                    let _ = conn.await;
                })))
            }
        }
    }
}

fn unreachable_upstream() -> Response<GwBody> {
    errors::reply(StatusCode::BAD_GATEWAY, Kind::Api, "the gateway could not reach the upstream, or it closed the connection")
}

/// The upstream's reply as the client gets it: same status, same body, its headers less the
/// hop-by-hop ones. A redirect is neither followed nor passed on.
fn reply(resp: Response<Incoming>, guard: ConnGuard) -> Response<GwBody> {
    let (parts, inner) = resp.into_parts();
    if parts.status.is_redirection() {
        return errors::reply(StatusCode::BAD_GATEWAY, Kind::Api, "the upstream answered with a redirect, which the gateway does not follow");
    }
    let named: Vec<String> = parts
        .headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|n| n.trim().to_ascii_lowercase())
        .collect();
    let mut out = Response::new(GwBody::Upstream { inner, _guard: guard });
    *out.status_mut() = parts.status;
    let h = out.headers_mut();
    for (name, value) in &parts.headers {
        let n = name.as_str();
        if !HOP_BY_HOP.contains(&n) && !named.iter().any(|x| x == n) {
            h.append(name.clone(), value.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_roots_only() {
        let c = tls_config().expect("tls config");
        assert_eq!(c.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert_eq!(roots().len(), webpki_roots::TLS_SERVER_ROOTS.len());
        assert!(roots().len() > 100, "the bundled roots are there");
    }
}
