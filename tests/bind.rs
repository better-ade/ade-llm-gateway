//! AC 1: the gateway listens on 127.0.0.1 only.

mod common;

use std::net::{Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The most connections the gateway serves at once (src/server.rs).
const CAP: usize = 128;

fn nothing_listens(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_err()
}

fn assert_nothing_listens(port: u16) {
    assert!(nothing_listens(SocketAddr::from(([127, 0, 0, 1], port))), "something listens on 127.0.0.1:{port}");
    assert!(nothing_listens(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port)), "something listens on [::1]:{port}");
}

#[test]
fn loopback_only() {
    let t = TempDir::new("bind");
    let helpers = t.sub("helpers");
    let run = t.sub("run");
    let token = token_helper(&helpers);
    let key = key_helper(&helpers, "key.sh", "upstream-key");
    let config = helpers.join("gateway.toml");

    // A config that names any address but 127.0.0.1: exit 2, one line, nothing listens.
    let refused = [
        "0.0.0.0",
        "::",
        "::1",
        "[::1]",
        "192.168.1.10",
        "10.0.0.7",
        "172.16.0.1",
        "gateway.example.com",
        "localhost",
        "127.0.0.2",
        "127.0.0.1:8080",
        " 127.0.0.1",
        "",
    ];
    for addr in refused {
        let port = free_port();
        Cfg::new(port, "http://127.0.0.1:9", &key, &token).top(&format!("listen_address = {}", toml_str(addr))).write(&config);
        let exit = run_to_exit(&config, &run, &[], &[]);
        assert_eq!(exit.code, Some(2), "listen_address {addr:?}: {exit:?}");
        assert_one_line(&exit.stderr);
        assert!(exit.stderr.contains("listen_address"), "the refusal names the field: {:?}", exit.stderr);
        assert!(exit.stdout.is_empty(), "stdout: {:?}", exit.stdout);
        assert_nothing_listens(port);
    }

    // Other names for an address are not settings: refused as unknown fields.
    for (field, line) in [
        ("listen", "listen = \"0.0.0.0:4141\""),
        ("host", "host = \"0.0.0.0\""),
        ("bind", "bind = \"0.0.0.0\""),
        ("address", "address = \"::\""),
        ("listen_addr", "listen_addr = \"0.0.0.0\""),
    ] {
        let port = free_port();
        Cfg::new(port, "http://127.0.0.1:9", &key, &token).top(line).write(&config);
        let exit = run_to_exit(&config, &run, &[], &[]);
        assert_eq!(exit.code, Some(2), "{line}: {exit:?}");
        assert_one_line(&exit.stderr);
        assert!(exit.stderr.contains(field), "the refusal names {field}: {:?}", exit.stderr);
        assert_nothing_listens(port);
    }

    // No flag changes the address: any argument but --config is refused.
    let port = free_port();
    Cfg::new(port, "http://127.0.0.1:9", &key, &token).write(&config);
    for extra in [
        &["--listen", "0.0.0.0"][..],
        &["--host", "0.0.0.0"][..],
        &["--bind", "0.0.0.0:4141"][..],
        &["--address=0.0.0.0"][..],
        &["0.0.0.0"][..],
    ] {
        let exit = run_to_exit(&config, &run, extra, &[]);
        assert_eq!(exit.code, Some(2), "{extra:?}: {exit:?}");
        assert_one_line(&exit.stderr);
        assert_nothing_listens(port);
    }

    // No environment variable changes the address.
    let env = [
        ("ADE_LLM_GATEWAY_LISTEN", "0.0.0.0"),
        ("ADE_LLM_GATEWAY_ADDRESS", "0.0.0.0"),
        ("ADE_LLM_GATEWAY_HOST", "0.0.0.0"),
        ("HOST", "0.0.0.0"),
        ("BIND", "0.0.0.0"),
        ("BIND_ADDRESS", "0.0.0.0"),
        ("LISTEN_ADDRESS", "0.0.0.0"),
        ("ADDRESS", "::"),
    ];
    let gw = Gateway::start(&config, &run, port, &env);
    assert!(gw.stderr().contains(&format!("listening on 127.0.0.1:{port}")), "{}", gw.stderr());
    assert!(TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_secs(2)).is_ok());
    assert!(nothing_listens(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port)), "listens on [::1]");
    if let Some(ip) = lan_ip() {
        assert!(nothing_listens(SocketAddr::new(ip, port)), "listens on the LAN address {ip}");
    }
    drop(gw);

    // Naming 127.0.0.1 itself is allowed.
    let port = free_port();
    Cfg::new(port, "http://127.0.0.1:9", &key, &token).top("listen_address = \"127.0.0.1\"").write(&config);
    let gw = Gateway::start(&config, &run, port, &[]);
    assert!(gw.stderr().contains(&format!("listening on 127.0.0.1:{port}")));
}

/// One request on a raw connection, with `connection: close`; returns all that came back.
async fn raw_post(s: &mut tokio::net::TcpStream, port: u16) -> String {
    let body = "{\"model\":\"m\",\"messages\":[]}";
    let req = format!(
        "POST /v1/messages HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nx-api-key: {TOKEN}\r\ncontent-type: application/json\r\nanthropic-version: 2023-06-01\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    if s.write_all(req.as_bytes()).await.is_err() {
        return String::new();
    }
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await;
    String::from_utf8_lossy(&got).into_owned()
}

async fn connect(port: u16) -> tokio::net::TcpStream {
    tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("connect to the gateway")
}

/// A new connection gets an answer within `within` (slots or descriptors may take a moment to free).
async fn serves_again(port: u16, within: Duration) {
    let deadline = Instant::now() + within;
    loop {
        let r = raw_post(&mut connect(port).await, port).await;
        if r.starts_with("HTTP/1.1 200") {
            return;
        }
        assert!(Instant::now() < deadline, "the gateway does not serve new connections: {r:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// CPU time a process has used, from `ps -o time=` (macOS `[[dd-]hh:]mm:ss.ss`, Linux `[dd-]hh:mm:ss`).
fn cpu_seconds(pid: u32) -> f64 {
    let out = std::process::Command::new("ps").args(["-o", "time=", "-p", &pid.to_string()]).output().expect("run ps");
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let (days, rest) = match text.split_once('-') {
        Some((d, r)) => (d.parse::<f64>().expect("ps days"), r.to_string()),
        None => (0.0, text.clone()),
    };
    days * 86400.0 + rest.split(':').fold(0.0, |acc, p| acc * 60.0 + p.parse::<f64>().unwrap_or_else(|_| panic!("ps time {text:?}")))
}

/// Review finding F1: past the connection cap a new connection is closed at once, and the ones inside
/// the cap keep working; a closed connection frees its slot.
#[tokio::test(flavor = "multi_thread")]
async fn connections_capped() {
    let hs = harness("cap", ok_json, |_, _| {}).await;
    let port = hs.port;
    let mut idle = Vec::new();
    for _ in 0..CAP {
        idle.push(connect(port).await);
    }
    let mut extra = connect(port).await;
    let mut buf = [0u8; 256];
    let got = tokio::time::timeout(Duration::from_secs(5), extra.read(&mut buf)).await;
    assert!(matches!(got, Ok(Ok(0)) | Ok(Err(_))), "a connection past the cap of {CAP} was kept open: {got:?}");

    let r = raw_post(&mut idle[0], port).await;
    assert!(r.starts_with("HTTP/1.1 200"), "the first connection inside the cap: {r:?}");
    let r = raw_post(&mut idle[CAP - 1], port).await;
    assert!(r.starts_with("HTTP/1.1 200"), "the last connection inside the cap: {r:?}");

    drop(idle);
    serves_again(port, Duration::from_secs(5)).await;
}

/// Review finding F1: when accept fails (no file descriptor left) the gateway backs off instead of
/// spinning, and serves again once descriptors are free. The spin shows on Linux, where the connection
/// stays queued and accept fails again at once; macOS drops a connection it has no descriptor for.
#[tokio::test(flavor = "multi_thread")]
async fn accept_errors_back_off() {
    let t = TempDir::new("emfile");
    let helpers = t.sub("helpers");
    let run = t.sub("run");
    let fake = Fake::start(ok_json).await;
    let token = token_helper(&helpers);
    let key = key_helper(&helpers, "key.sh", "upstream-key");
    let port = free_port();
    let config = Cfg::new(port, &fake.url(), &key, &token).write(&helpers.join("gateway.toml"));
    let gw = Gateway::start_with_fd_limit(&config, &run, port, 32);

    // More connections than the gateway has descriptors for: the rest wait in the backlog, and accept fails.
    let mut held = Vec::new();
    for _ in 0..48 {
        held.push(connect(port).await);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = cpu_seconds(gw.pid());
    tokio::time::sleep(Duration::from_secs(3)).await;
    let used = cpu_seconds(gw.pid()) - before;
    assert!(used < 1.0, "the gateway spun on accept errors: {used:.2} s of CPU in 3 s");

    drop(held);
    serves_again(port, Duration::from_secs(10)).await;
    drop(gw);
}
