//! AC 2, 3, 4 and 8: bytes through, streaming, headers, paths and limits.

mod common;

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use hyper::body::Bytes;
use tokio::sync::mpsc;

/// Bytes no JSON parser would leave alone: the gateway must not read or change them.
const ODD_BODY: &[u8] = b"{\"model\":\"m\",  \"max_tokens\":1,\"messages\":[{\"role\":\"user\",\"content\":\"h\\u00e9 \xff\x00\r\n\"}]}  \n";

fn odd_status_body(status: u16) -> Vec<u8> {
    let mut b = format!("{{\"status\":{status}}} ").into_bytes();
    b.push(0xff);
    b
}

#[tokio::test(flavor = "multi_thread")]
async fn passthrough_json() {
    let reply_body: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let rb = reply_body.clone();
    let hs = harness(
        "json",
        move |s: &Seen| {
            let status = if s.body.ends_with(b"#529") {
                529
            } else if s.body.ends_with(b"#400") {
                400
            } else if s.body.ends_with(b"#201") {
                201
            } else {
                200
            };
            let body = if status == 200 { rb.clone() } else { odd_status_body(status) };
            reply(status, &[("content-type", "application/json"), ("request-id", "req_0123")], &body)
        },
        |cfg, _| cfg.base_url.push_str("/anthropic"),
    )
    .await;
    assert!(!ODD_BODY.windows(8).any(|w| w == b"\"stream\""), "the body has no stream field");

    // Status and body come back byte for byte; the body reaches <base_url>/v1/messages unchanged.
    let r = post(hs.port, "/v1/messages", ODD_BODY).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, reply_body, "the reply body is byte-identical");
    assert_eq!(r.header("content-type").as_deref(), Some("application/json"));
    assert_eq!(r.header("request-id").as_deref(), Some("req_0123"));
    let seen = hs.fake.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].uri, "/anthropic/v1/messages");
    assert_eq!(seen[0].body, ODD_BODY, "the request body is byte-identical");

    // Claude Code adds ?beta=true: the query goes along.
    let r = post(hs.port, "/v1/messages?beta=true", ODD_BODY).await;
    assert_eq!(r.status, 200);
    assert_eq!(hs.fake.seen()[1].uri, "/anthropic/v1/messages?beta=true");

    // Other statuses come back as they are, body included.
    for code in [201u16, 400, 529] {
        let mut body = ODD_BODY.to_vec();
        body.extend_from_slice(format!("#{code}").as_bytes());
        let r = post(hs.port, "/v1/messages", &body).await;
        assert_eq!(r.status, code);
        assert_eq!(r.body, odd_status_body(code));
        assert_eq!(hs.fake.seen().last().expect("seen").body, body);
    }

    // An empty body is forwarded as empty, not refused or invented.
    let r = post(hs.port, "/v1/messages", b"").await;
    assert_eq!(r.status, 200);
    assert!(hs.fake.seen().last().expect("seen").body.is_empty());
}

/// A fake upstream whose replies stream from channels the test feeds.
fn streaming_fake(queue: Arc<Mutex<VecDeque<mpsc::Receiver<Bytes>>>>) -> impl Fn(&Seen) -> Reply + Send + Sync + 'static {
    move |_s: &Seen| {
        let rx = queue.lock().expect("queue").pop_front().expect("a queued stream");
        stream_reply(200, &[("content-type", "text/event-stream"), ("cache-control", "no-cache")], rx)
    }
}

const EV1: &[u8] = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\"}}\n\n";
const EV2: &[u8] = b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"Hi\"}}\n\n";
const EV3: &[u8] = b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";

#[tokio::test(flavor = "multi_thread")]
async fn passthrough_stream() {
    let queue = Arc::new(Mutex::new(VecDeque::new()));
    let hs = harness("stream", streaming_fake(Arc::clone(&queue)), |_, _| {}).await;
    let body = b"{\"model\":\"m\",\"stream\":true,\"messages\":[]}";

    // Event 1 reaches the client while the upstream is still open: nothing is buffered.
    let (tx, rx) = mpsc::channel(8);
    queue.lock().expect("queue").push_back(rx);
    tx.send(Bytes::from_static(EV1)).await.expect("send event 1");
    let mut s = open_stream(hs.port, "/v1/messages", body).await;
    assert_eq!(s.status, 200);
    assert_eq!(s.headers.get("content-type").map(|v| v.as_bytes()), Some(&b"text/event-stream"[..]));
    let first = s.read_at_least(EV1.len(), Duration::from_secs(5)).await;
    assert_eq!(first, EV1, "event 1 arrives alone, before the upstream finishes");
    assert!(!tx.is_closed(), "the upstream is still open");

    // The rest arrives in order, and the stream ends when the upstream ends.
    tx.send(Bytes::from_static(EV2)).await.expect("send event 2");
    tx.send(Bytes::from_static(EV3)).await.expect("send event 3");
    drop(tx);
    let rest = s.read_to_end(Duration::from_secs(5)).await;
    assert_eq!(rest, [EV2, EV3].concat());
    assert_eq!(hs.fake.seen()[0].body, body);

    // A client that goes away drops the upstream request.
    let (tx, rx) = mpsc::channel(8);
    queue.lock().expect("queue").push_back(rx);
    tx.send(Bytes::from_static(EV1)).await.expect("send event 1");
    let mut s = open_stream(hs.port, "/v1/messages", body).await;
    assert_eq!(s.read_at_least(EV1.len(), Duration::from_secs(5)).await, EV1);
    assert!(!tx.is_closed());
    s.disconnect();
    tokio::time::timeout(Duration::from_secs(5), tx.closed())
        .await
        .expect("the upstream request is dropped within 5 s of the client leaving");
}

#[tokio::test(flavor = "multi_thread")]
async fn headers_forwarded() {
    let up_headers: &[(&str, &str)] = &[
        ("content-type", "application/json"),
        ("request-id", "req_42"),
        ("retry-after", "7"),
        ("anthropic-ratelimit-requests-remaining", "5"),
        ("x-should-retry", "true"),
        ("connection", "x-up-hop"),
        ("x-up-hop", "1"),
        ("keep-alive", "timeout=5"),
        ("proxy-authenticate", "Basic realm=up"),
        ("set-cookie", "session=up-cookie"),
    ];

    for mode in ["x-api-key", "bearer"] {
        let hs = harness(
            "headers",
            move |_s: &Seen| reply(200, up_headers, b"{}"),
            move |cfg, _| {
                if mode == "bearer" {
                    cfg.auth_header = Some("bearer".into());
                }
            },
        )
        .await;
        let mut hdrs = good_headers(hs.port);
        hdrs.extend([
            h("authorization", &format!("Bearer {TOKEN}")),
            h("anthropic-beta", "prompt-caching-2024-07-31,interleaved-thinking-2025-05-14"),
            h("anthropic-beta", "fine-grained-tool-streaming-2025-05-14"),
            h("accept", "application/json"),
            h("user-agent", "claude-cli/9.9.9 (external, cli)"),
            h("connection", "keep-alive, x-hop-named"),
            h("x-hop-named", "1"),
            h("keep-alive", "timeout=5"),
            h("te", "trailers"),
            h("proxy-authorization", "Basic cHJveHk6cHc="),
            h("proxy-connection", "keep-alive"),
            h("cookie", "a=b"),
            h("x-forwarded-for", "10.9.8.7"),
        ]);
        let r = send(hs.port, "POST", "/v1/messages", &hdrs, chunked(&[b"{\"model\":", b"\"m\"}"])).await;
        assert_eq!(r.status, 200, "{mode}: {}", r.text());

        let seen = &hs.fake.seen()[0];
        assert_eq!(seen.values("anthropic-version"), ["2023-06-01"]);
        assert_eq!(
            seen.values("anthropic-beta"),
            ["prompt-caching-2024-07-31,interleaved-thinking-2025-05-14", "fine-grained-tool-streaming-2025-05-14"]
        );
        assert_eq!(seen.values("content-type"), ["application/json"]);
        assert_eq!(seen.values("accept"), ["application/json"]);
        assert_eq!(seen.values("user-agent"), ["claude-cli/9.9.9 (external, cli)"]);
        assert_eq!(seen.values("host"), [hs.fake.addr.to_string()], "the Host is the upstream's");
        assert_eq!(seen.body, b"{\"model\":\"m\"}");
        assert_eq!(seen.values("content-length"), ["13"]);

        // The key comes from the helper, in the header the config names; the client's never goes.
        if mode == "bearer" {
            assert_eq!(seen.values("authorization"), ["Bearer upstream-key-1"]);
            assert!(!seen.has("x-api-key"));
        } else {
            assert_eq!(seen.values("x-api-key"), ["upstream-key-1"]);
            assert!(!seen.has("authorization"));
        }
        for (name, value) in &seen.headers {
            assert!(!String::from_utf8_lossy(value).contains(TOKEN), "the local token reached the upstream in {name}");
        }

        // Hop-by-hop headers (and anything else not on the list) stay behind.
        for gone in [
            "connection",
            "x-hop-named",
            "keep-alive",
            "te",
            "transfer-encoding",
            "proxy-authorization",
            "proxy-connection",
            "upgrade",
            "trailer",
            "cookie",
            "x-forwarded-for",
            "origin",
        ] {
            assert!(!seen.has(gone), "{mode}: {gone} reached the upstream");
        }

        // On the way back: the upstream's own headers arrive; hop-by-hop ones and cookies do not.
        assert_eq!(r.header("request-id").as_deref(), Some("req_42"));
        assert_eq!(r.header("retry-after").as_deref(), Some("7"));
        assert_eq!(r.header("anthropic-ratelimit-requests-remaining").as_deref(), Some("5"));
        assert_eq!(r.header("x-should-retry").as_deref(), Some("true"));
        for gone in ["x-up-hop", "keep-alive", "proxy-authenticate", "set-cookie"] {
            assert!(r.header(gone).is_none(), "{mode}: {gone} reached the client");
        }
        assert!(r.header("connection").is_none_or(|v| !v.contains("x-up-hop")));
    }
}

/// Sends a request head with a content-length and no body, then reads the reply head.
fn head_only(port: u16, length: u64) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let head = format!(
        "POST /v1/messages HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nx-api-key: {TOKEN}\r\ncontent-type: application/json\r\ncontent-length: {length}\r\n\r\n"
    );
    s.write_all(head.as_bytes()).expect("write head");
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while !got.ends_with(b"}}") {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn paths_and_limits() {
    let hs = harness("paths", |s: &Seen| reply(200, &[("content-type", "application/json")], &s.body), |cfg, _| {
        cfg.max_body = Some(1024);
    })
    .await;
    let port = hs.port;

    // count_tokens passes through like messages.
    let body = b"{\"model\":\"m\",\"messages\":[{\"role\":\"user\",\"content\":\"count me\"}]}";
    let r = post(port, "/v1/messages/count_tokens", body).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, body);
    assert_eq!(hs.fake.seen()[0].uri, "/v1/messages/count_tokens");
    assert_eq!(hs.fake.seen()[0].body, body);
    let r = post(port, "/v1/messages/count_tokens?beta=true", body).await;
    assert_eq!(r.status, 200);
    assert_eq!(hs.fake.seen()[1].uri, "/v1/messages/count_tokens?beta=true");
    let forwarded = hs.fake.count();

    // Any other path: 404, in the Anthropic error shape.
    for (method, path) in [
        ("POST", "/"),
        ("GET", "/"),
        ("POST", "/v1/models"),
        ("GET", "/v1/models"),
        ("POST", "/v1/complete"),
        ("POST", "/v1/messages/"),
        ("POST", "/v1/messagesx"),
        ("POST", "/v1/messages/batches"),
        ("POST", "/v1/messages/count_tokens/x"),
        ("POST", "/v1//messages"),
        ("POST", "//v1/messages"),
        ("POST", "/V1/MESSAGES"),
        ("POST", "/v1/messages%2Fcount_tokens"),
        ("POST", "/v1/./messages"),
        ("POST", "/anthropic/v1/messages"),
    ] {
        let r = send(port, method, path, &good_headers(port), full(b"{}")).await;
        assert_anthropic_error(&r, 404, "not_found_error");
    }

    // Any other method on the two paths: 405, in the Anthropic error shape.
    for path in ["/v1/messages", "/v1/messages/count_tokens", "/v1/messages?beta=true"] {
        for method in ["GET", "PUT", "PATCH", "DELETE", "OPTIONS"] {
            let r = send(port, method, path, &good_headers(port), full(b"")).await;
            assert_anthropic_error(&r, 405, "invalid_request_error");
            assert_eq!(r.header("allow").as_deref(), Some("POST"));
        }
        let r = send(port, "HEAD", path, &good_headers(port), full(b"")).await;
        assert_eq!(r.status, 405);
    }
    assert_eq!(hs.fake.count(), forwarded, "nothing refused was forwarded");

    // The limit: 1024 bytes pass; 1025 are refused with 413, by length or by counting.
    let at = vec![b'a'; 1024];
    let r = post(port, "/v1/messages", &at).await;
    assert_eq!(r.status, 200);
    assert_eq!(hs.fake.seen().last().expect("seen").body.len(), 1024);
    let forwarded = hs.fake.count();
    let over = vec![b'a'; 1025];
    let r = post(port, "/v1/messages", &over).await;
    assert_anthropic_error(&r, 413, "request_too_large");
    let r = send(port, "POST", "/v1/messages", &good_headers(port), chunked(&[&over[..600], &over[600..]])).await;
    assert_anthropic_error(&r, 413, "request_too_large");
    let r = send(port, "POST", "/v1/messages/count_tokens", &good_headers(port), full(&over)).await;
    assert_anthropic_error(&r, 413, "request_too_large");
    assert_eq!(hs.fake.count(), forwarded, "nothing over the limit was forwarded");
    drop(hs);

    // The default limit is 32 MiB: exactly 32 MiB passes, one byte more is refused.
    let hs = harness("limit", |s: &Seen| reply(200, &[], format!("{}", s.body.len()).as_bytes()), |_, _| {}).await;
    let big = vec![b'b'; 32 * 1024 * 1024];
    let r = post(hs.port, "/v1/messages", &big).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "33554432");
    let port = hs.port;
    let head = tokio::task::spawn_blocking(move || head_only(port, 32 * 1024 * 1024 + 1)).await.expect("head");
    assert!(head.starts_with("HTTP/1.1 413"), "{head}");
    assert!(head.contains("\"type\":\"request_too_large\""), "{head}");
    assert_eq!(hs.fake.count(), 1);
}
