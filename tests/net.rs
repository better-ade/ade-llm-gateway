//! AC 9: the only outbound connection is to the configured upstream.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::AsyncReadExt;

const BODY: &[u8] = b"{\"model\":\"m\",\"messages\":[]}";

/// A TLS listener with a self-signed certificate no bundled root vouches for.
struct UntrustedTls {
    port: u16,
    errors: Arc<std::sync::Mutex<Vec<String>>>,
    handshakes_done: Arc<AtomicUsize>,
    handshakes_failed: Arc<AtomicUsize>,
    bytes_after: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl UntrustedTls {
    async fn start() -> UntrustedTls {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let cert = CertificateDer::from_pem_file(format!("{dir}/untrusted-selfsigned.cert.pem")).expect("fixture cert");
        let key = PrivateKeyDer::from_pem_file(format!("{dir}/untrusted-selfsigned.key.pem")).expect("fixture key");
        // rustls 0.23.48 deprecates the ring provider (no post-quantum key exchange); see docs/notes/GW1.md.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("tls bind");
        let port = listener.local_addr().expect("tls addr").port();
        let (done, failed, bytes) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let errors = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (d, f, b, errs) = (Arc::clone(&done), Arc::clone(&failed), Arc::clone(&bytes), Arc::clone(&errors));
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { continue };
                let (acceptor, d, f, b, errs) = (acceptor.clone(), Arc::clone(&d), Arc::clone(&f), Arc::clone(&b), Arc::clone(&errs));
                tokio::spawn(async move {
                    match acceptor.accept(stream).await {
                        Ok(mut tls) => {
                            d.fetch_add(1, Ordering::SeqCst);
                            let mut buf = [0u8; 1024];
                            if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), tls.read(&mut buf)).await {
                                b.fetch_add(n, Ordering::SeqCst);
                            }
                        }
                        Err(e) => {
                            errs.lock().expect("errors").push(format!("{e:?}"));
                            f.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                });
            }
        });
        UntrustedTls { port, errors, handshakes_done: done, handshakes_failed: failed, bytes_after: bytes, task }
    }
}

impl Drop for UntrustedTls {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_only() {
    let decoy = Decoy::start().await;
    let decoy_url = format!("http://127.0.0.1:{}", decoy.port);

    // Proxy variables point at the decoy: the gateway ignores them and goes straight to the upstream.
    let proxy_env: Vec<(&str, &str)> = [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "ADE_LLM_GATEWAY_UPSTREAM",
        "ANTHROPIC_BASE_URL",
    ]
    .iter()
    .map(|k| (*k, decoy_url.as_str()))
    .collect();
    let redirect_to = format!("{decoy_url}/v1/messages");
    let hs = harness_env(
        "net",
        move |s: &Seen| {
            let text = s.body_text();
            for code in [301u16, 302, 303, 307, 308] {
                if text.ends_with(&format!("#{code}")) {
                    return reply(code, &[("location", &redirect_to)], b"moved");
                }
            }
            ok_json(s)
        },
        |_, _| {},
        &proxy_env,
    )
    .await;
    for _ in 0..3 {
        assert_eq!(post(hs.port, "/v1/messages", BODY).await.status, 200);
    }
    assert_eq!(hs.fake.count(), 3);

    // A redirect is not followed and not handed to the client: 502, no Location.
    for code in [301u16, 302, 303, 307, 308] {
        let before = hs.fake.count();
        let mut body = BODY.to_vec();
        body.extend_from_slice(format!("#{code}").as_bytes());
        let r = post(hs.port, "/v1/messages", &body).await;
        assert_anthropic_error(&r, 502, "api_error");
        assert!(r.header("location").is_none(), "{code}: the Location reached the client");
        assert_eq!(hs.fake.count(), before + 1, "{code}: one request, no follow-up");
    }
    drop(hs);
    assert_eq!(decoy.count(), 0, "the decoy saw a connection");

    // The upstream must be https, or http on loopback only; anything else is refused at load.
    let t = TempDir::new("net-urls");
    let helpers = t.sub("helpers");
    let run = t.sub("run");
    let token = token_helper(&helpers);
    let key = key_helper(&helpers, "key.sh", "upstream-key");
    let config = helpers.join("gateway.toml");
    for url in [
        "http://api.example.com",
        "http://api.example.com/anthropic",
        "http://192.168.1.5:11434",
        "http://10.0.0.7:11434",
        "http://0.0.0.0:11434",
        "http://[::]:11434",
        "http://[::ffff:127.0.0.1]:11434",
        "http://localhost:11434",
        "http://127.1:11434",
        "http://127.0.0.1.nip.io:11434",
        "ftp://api.example.com",
        "ws://127.0.0.1:11434",
        "file:///etc/hosts",
        "api.example.com",
        "https://",
        "https:///v1",
        "https://user:pw@api.example.com",
        "https://api.example.com/?x=1",
        "https://api.example.com/#frag",
        "https://api.example.com:0",
        "https://api.example.com:99999",
        "https://api .example.com",
        "https://api.example.com/a b",
        "",
    ] {
        let port = free_port();
        Cfg::new(port, url, &key, &token).write(&config);
        let exit = run_to_exit(&config, &run, &[], &[]);
        assert_eq!(exit.code, Some(2), "{url:?}: {exit:?}");
        assert_one_line(&exit.stderr);
        assert!(exit.stderr.contains("base_url"), "{url:?}: {}", exit.stderr);
    }

    // Accepted: https anywhere, http on 127/8 or ::1. Starting contacts nothing.
    for url in [
        "https://upstream.invalid",
        "https://upstream.invalid/anthropic",
        "https://upstream.invalid:8443/anthropic/",
        "https://203.0.113.9",
        "http://127.0.0.1:11434",
        "http://127.0.0.5:11434",
        "http://[::1]:11434",
    ] {
        let port = free_port();
        Cfg::new(port, url, &key, &token).write(&config);
        let gw = Gateway::start(&config, &run, port, &[]);
        drop(gw);
    }

    // TLS is checked against the bundled roots: a self-signed upstream is refused before any HTTP.
    let tls = UntrustedTls::start().await;
    let port = free_port();
    Cfg::new(port, &format!("https://127.0.0.1:{}", tls.port), &key, &token).write(&config);
    let gw = Gateway::start(&config, &run, port, &[]);
    let r = post(port, "/v1/messages", BODY).await;
    assert_anthropic_error(&r, 502, "api_error");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(tls.handshakes_failed.load(Ordering::SeqCst), 1, "the gateway tried TLS once and gave up");
    assert_eq!(tls.handshakes_done.load(Ordering::SeqCst), 0, "the untrusted certificate was accepted");
    assert_eq!(tls.bytes_after.load(Ordering::SeqCst), 0, "a request went over an untrusted connection");
    let errors = tls.errors.lock().expect("errors").clone();
    assert!(errors.iter().all(|e| e.contains("UnknownCA")), "the gateway refused the certificate as unknown: {errors:?}");
    drop(gw);
    assert_eq!(decoy.count(), 0, "the decoy saw a connection");
}
