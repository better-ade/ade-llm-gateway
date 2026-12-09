//! AC 1: the gateway listens on 127.0.0.1 only.

mod common;

use std::net::{Ipv6Addr, SocketAddr, TcpStream};
use std::time::Duration;

use common::*;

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
