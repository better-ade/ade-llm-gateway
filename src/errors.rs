//! Replies the gateway makes itself, in the Anthropic error shape, so Claude Code shows a real
//! message. Every message is a `&'static str`: no key, header value, body or config value can reach one.

use std::pin::Pin;
use std::task::{Context, Poll};

use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::header::{ALLOW, CONTENT_TYPE, HeaderValue};
use hyper::{Response, StatusCode};

/// The upstream connection behind a streamed reply: dropping it closes the connection.
pub struct ConnGuard {
    pub(crate) _sender: hyper::client::conn::http1::SendRequest<http_body_util::Full<Bytes>>,
    pub(crate) task: tokio::task::JoinHandle<()>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The body of every reply: either bytes the gateway made, or the upstream's body, frame by frame.
pub enum GwBody {
    Full(Option<Bytes>),
    Upstream { inner: Incoming, _guard: ConnGuard },
}

impl Body for GwBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        match self.get_mut() {
            GwBody::Full(b) => Poll::Ready(b.take().map(|b| Ok(Frame::data(b)))),
            GwBody::Upstream { inner, .. } => Pin::new(inner).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            GwBody::Full(b) => b.is_none(),
            GwBody::Upstream { inner, .. } => inner.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            GwBody::Full(Some(b)) => SizeHint::with_exact(b.len() as u64),
            GwBody::Full(None) => SizeHint::with_exact(0),
            GwBody::Upstream { inner, .. } => inner.size_hint(),
        }
    }
}

/// The Anthropic error types the gateway uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Authentication,
    Permission,
    NotFound,
    InvalidRequest,
    TooLarge,
    Api,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Authentication => "authentication_error",
            Kind::Permission => "permission_error",
            Kind::NotFound => "not_found_error",
            Kind::InvalidRequest => "invalid_request_error",
            Kind::TooLarge => "request_too_large",
            Kind::Api => "api_error",
        }
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// `{"type":"error","error":{"type":"<kind>","message":"<message>"}}`
pub fn body(kind: Kind, message: &'static str) -> String {
    format!("{{\"type\":\"error\",\"error\":{{\"type\":\"{}\",\"message\":\"{}\"}}}}", kind.name(), json_escape(message))
}

pub fn reply(status: StatusCode, kind: Kind, message: &'static str) -> Response<GwBody> {
    let mut r = Response::new(GwBody::Full(Some(Bytes::from(body(kind, message)))));
    *r.status_mut() = status;
    r.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

/// A helper command failed: retrying the same request will not help, so the client is told not to.
pub fn helper_failed(message: &'static str) -> Response<GwBody> {
    let mut r = reply(StatusCode::BAD_GATEWAY, Kind::Api, message);
    r.headers_mut().insert("x-should-retry", HeaderValue::from_static("false"));
    r
}

pub fn method_not_allowed() -> Response<GwBody> {
    let mut r = reply(StatusCode::METHOD_NOT_ALLOWED, Kind::InvalidRequest, "only POST is allowed on this path");
    r.headers_mut().insert(ALLOW, HeaderValue::from_static("POST"));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_anthropic_shape() {
        assert_eq!(
            body(Kind::NotFound, "no such path"),
            "{\"type\":\"error\",\"error\":{\"type\":\"not_found_error\",\"message\":\"no such path\"}}"
        );
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\u000ad");
        let r = helper_failed("the key command failed");
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(r.headers().get("x-should-retry").map(|v| v.as_bytes()), Some(&b"false"[..]));
        assert_eq!(method_not_allowed().headers().get(ALLOW).map(|v| v.as_bytes()), Some(&b"POST"[..]));
    }
}
