//! The listener on 127.0.0.1 and the checks every request passes, in order: Host and Origin, the
//! local token, the path, the method, the body size. Then the proxy. No request is logged.

use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, CONTENT_LENGTH, HOST, HeaderMap, ORIGIN};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::config::Config;
use crate::errors::{self, GwBody, Kind};
use crate::proxy::{self, Proxy};
use crate::secret::Cached;

const PATHS: &[&str] = &["/v1/messages", "/v1/messages/count_tokens"];
/// The most connections served at once. A connection past it is closed at once, so idle
/// connections cannot use up the process's file descriptors.
const MAX_CONNECTIONS: usize = 128;
/// The pause after a failed accept (no file descriptor left, say), so the loop does not spin.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

struct State {
    host: String,
    max_body: u64,
    token: Cached,
    proxy: Proxy,
}

pub async fn run(cfg: Config) -> ExitCode {
    let tls = match proxy::tls_config() {
        Ok(t) => t,
        Err(_) => {
            eprintln!("ade-llm-gateway: cannot set up TLS");
            return ExitCode::from(1);
        }
    };
    let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, cfg.port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("ade-llm-gateway: cannot listen on 127.0.0.1:{}: {}", cfg.port, e.kind());
            return ExitCode::from(1);
        }
    };
    let state = Arc::new(State {
        host: format!("127.0.0.1:{}", cfg.port),
        max_body: cfg.max_body,
        token: Cached::new(cfg.token.helper, cfg.token.cache),
        proxy: Proxy::new(cfg.upstream, tls),
    });
    eprintln!("ade-llm-gateway {}: listening on {}", env!("CARGO_PKG_VERSION"), state.host);

    let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(s) => s,
        Err(_) => {
            eprintln!("ade-llm-gateway: cannot watch for SIGTERM");
            return ExitCode::from(1);
        }
    };
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let stream = match accepted {
                    Ok((stream, _)) => stream,
                    Err(_) => {
                        tokio::time::sleep(ACCEPT_BACKOFF).await;
                        continue;
                    }
                };
                let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _slot = slot;
                    let svc = service_fn(move |req| {
                        let state = Arc::clone(&state);
                        async move { Ok::<_, Infallible>(handle(&state, req).await) }
                    });
                    let _ = http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(30))
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
            _ = tokio::signal::ctrl_c() => break,
            _ = term.recv() => break,
        }
    }
    eprintln!("ade-llm-gateway: stopping");
    ExitCode::SUCCESS
}

async fn handle(state: &State, req: Request<Incoming>) -> Response<GwBody> {
    if !local(state, &req) {
        return errors::reply(StatusCode::FORBIDDEN, Kind::Permission, "this gateway answers local requests only: Host must be its own address, and no Origin");
    }
    if let Err(r) = authorised(state, req.headers()).await {
        return r;
    }
    if !PATHS.contains(&req.uri().path()) {
        return errors::reply(StatusCode::NOT_FOUND, Kind::NotFound, "this gateway serves POST /v1/messages and /v1/messages/count_tokens only");
    }
    if req.method() != Method::POST {
        return errors::method_not_allowed();
    }
    let too_large = || errors::reply(StatusCode::PAYLOAD_TOO_LARGE, Kind::TooLarge, "the request body is over the gateway's max_body_bytes");
    let declared = req.headers().get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > state.max_body) {
        return too_large();
    }
    let (parts, body) = req.into_parts();
    let body = match Limited::new(body, usize::try_from(state.max_body).unwrap_or(usize::MAX)).collect().await {
        Ok(c) => c.to_bytes(),
        Err(e) if e.is::<http_body_util::LengthLimitError>() => return too_large(),
        Err(_) => return errors::reply(StatusCode::BAD_REQUEST, Kind::InvalidRequest, "the request body could not be read"),
    };
    state.proxy.forward(&parts.uri, &parts.headers, body).await
}

/// Exactly one Host, and it is 127.0.0.1:<port>; an absolute URI names the same; no Origin at all.
fn local(state: &State, req: &Request<Incoming>) -> bool {
    let mut hosts = req.headers().get_all(HOST).iter();
    let one_host = matches!((hosts.next(), hosts.next()), (Some(h), None) if h.as_bytes() == state.host.as_bytes());
    let uri_ok = req.uri().authority().is_none_or(|a| a.as_str() == state.host);
    one_host && uri_ok && !req.headers().contains_key(ORIGIN)
}

/// Every token presented (each `x-api-key`, each `Authorization: Bearer`) must be the local token.
async fn authorised(state: &State, headers: &HeaderMap) -> Result<(), Response<GwBody>> {
    let refused = || errors::reply(StatusCode::UNAUTHORIZED, Kind::Authentication, "this gateway needs its local token, as x-api-key or Authorization: Bearer");
    let mut presented: Vec<&[u8]> = headers.get_all("x-api-key").iter().map(|v| v.as_bytes()).collect();
    let mut other_scheme = false;
    for v in headers.get_all(AUTHORIZATION) {
        let v = v.as_bytes();
        match v.get(..7) {
            Some(scheme) if scheme.eq_ignore_ascii_case(b"bearer ") => presented.push(&v[7..]),
            _ => other_scheme = true,
        }
    }
    if presented.is_empty() {
        return Err(refused());
    }
    let Ok((token, _)) = state.token.get().await else {
        return Err(errors::helper_failed("the local token command failed; check it runs and prints the token"));
    };
    let mut ok = !other_scheme;
    for p in presented {
        ok &= token_matches(token.expose(), p);
    }
    if ok { Ok(()) } else { Err(refused()) }
}

/// Constant-time in the content: every byte of the expected token is compared, whatever matches.
fn token_matches(expected: &[u8], presented: &[u8]) -> bool {
    let mut same = presented.len().ct_eq(&expected.len());
    for (i, e) in expected.iter().enumerate() {
        same &= e.ct_eq(presented.get(i).unwrap_or(&0));
    }
    same.into()
}

#[cfg(test)]
mod tests {
    use super::token_matches;

    #[test]
    fn token_compare() {
        assert!(token_matches(b"local-token", b"local-token"));
        assert!(!token_matches(b"local-token", b"local-tokem"));
        assert!(!token_matches(b"local-token", b"local-toke"));
        assert!(!token_matches(b"local-token", b"local-token-"));
        assert!(!token_matches(b"local-token", b""));
        assert!(!token_matches(b"local-token", b"\0\0\0\0\0\0\0\0\0\0\0"));
    }
}
