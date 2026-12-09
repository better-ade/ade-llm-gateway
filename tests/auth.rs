//! AC 7: every request needs the local token; the Host must be the gateway's; no Origin.

mod common;

use common::*;

const BODY: &[u8] = b"{\"model\":\"m\",\"messages\":[]}";

#[tokio::test(flavor = "multi_thread")]
async fn local_token() {
    let hs = harness("auth", ok_json, |cfg, helpers| {
        // The token helper counts its runs, so the test can see it is held like the key.
        let runs = sh_quote(&helpers.join("token.runs").display().to_string());
        let t = script(helpers, "token-counting.sh", &format!("echo run >> {runs}\nprintf '%s\\n' {}", sh_quote(TOKEN)));
        cfg.token_cmd = vec![t.display().to_string()];
    })
    .await;
    let p = hs.port;
    let token_runs = hs.helpers.join("token.runs");
    assert_eq!(runs(&token_runs), 0, "nothing runs before the first request");

    let ok_host = host(p);
    let bearer = format!("Bearer {TOKEN}");
    let lower_bearer = format!("bearer {TOKEN}");
    let longer = format!("{TOKEN}x");
    let shorter = &TOKEN[..TOKEN.len() - 1];
    let other_port = host(if p == 65535 { 1 } else { p + 1 });
    let localhost = format!("localhost:{p}");
    let ipv6 = format!("[::1]:{p}");
    let rebinding = format!("evil.example:{p}");
    let same_origin = format!("http://{ok_host}");

    // (what, headers besides content-type, expected status, error type)
    let rows: Vec<(&str, Vec<(&str, &str)>, u16, &str)> = vec![
        // The token, as x-api-key, as Bearer, or both (Claude Code's apiKeyHelper sends both).
        ("x-api-key", vec![("host", &ok_host), ("x-api-key", TOKEN)], 200, ""),
        ("bearer", vec![("host", &ok_host), ("authorization", &bearer)], 200, ""),
        ("bearer, any case", vec![("host", &ok_host), ("authorization", &lower_bearer)], 200, ""),
        ("both", vec![("host", &ok_host), ("x-api-key", TOKEN), ("authorization", &bearer)], 200, ""),
        // Missing or wrong: 401.
        ("none", vec![("host", &ok_host)], 401, "authentication_error"),
        ("empty", vec![("host", &ok_host), ("x-api-key", "")], 401, "authentication_error"),
        ("wrong", vec![("host", &ok_host), ("x-api-key", "local-token-wrong")], 401, "authentication_error"),
        ("longer", vec![("host", &ok_host), ("x-api-key", &longer)], 401, "authentication_error"),
        ("shorter", vec![("host", &ok_host), ("x-api-key", shorter)], 401, "authentication_error"),
        ("bearer wrong", vec![("host", &ok_host), ("authorization", "Bearer local-token-wrong")], 401, "authentication_error"),
        ("bearer empty", vec![("host", &ok_host), ("authorization", "Bearer ")], 401, "authentication_error"),
        ("bare token", vec![("host", &ok_host), ("authorization", TOKEN)], 401, "authentication_error"),
        ("basic", vec![("host", &ok_host), ("authorization", "Basic bG9jYWw6dG9rZW4=")], 401, "authentication_error"),
        (
            "right key, wrong bearer",
            vec![("host", &ok_host), ("x-api-key", TOKEN), ("authorization", "Bearer local-token-wrong")],
            401,
            "authentication_error",
        ),
        (
            "wrong key, right bearer",
            vec![("host", &ok_host), ("x-api-key", "local-token-wrong"), ("authorization", &bearer)],
            401,
            "authentication_error",
        ),
        (
            "right key, another scheme",
            vec![("host", &ok_host), ("x-api-key", TOKEN), ("authorization", "Basic bG9jYWw6dG9rZW4=")],
            401,
            "authentication_error",
        ),
        (
            "right bearer, a bare token too",
            vec![("host", &ok_host), ("authorization", &bearer), ("authorization", TOKEN)],
            401,
            "authentication_error",
        ),
        (
            "two keys, one wrong",
            vec![("host", &ok_host), ("x-api-key", TOKEN), ("x-api-key", "local-token-wrong")],
            401,
            "authentication_error",
        ),
        // A Host that is not 127.0.0.1:<port>, or any Origin: 403, even with the token.
        ("no host", vec![("x-api-key", TOKEN)], 403, "permission_error"),
        ("localhost", vec![("host", &localhost), ("x-api-key", TOKEN)], 403, "permission_error"),
        ("no port", vec![("host", "127.0.0.1"), ("x-api-key", TOKEN)], 403, "permission_error"),
        ("other port", vec![("host", &other_port), ("x-api-key", TOKEN)], 403, "permission_error"),
        ("ipv6", vec![("host", &ipv6), ("x-api-key", TOKEN)], 403, "permission_error"),
        ("a name", vec![("host", "gateway.example.com"), ("x-api-key", TOKEN)], 403, "permission_error"),
        ("rebinding", vec![("host", &rebinding), ("x-api-key", TOKEN)], 403, "permission_error"),
        ("two hosts", vec![("host", &ok_host), ("host", &ok_host), ("x-api-key", TOKEN)], 403, "permission_error"),
        (
            "origin, same host",
            vec![("host", &ok_host), ("x-api-key", TOKEN), ("origin", &same_origin)],
            403,
            "permission_error",
        ),
        ("origin null", vec![("host", &ok_host), ("x-api-key", TOKEN), ("origin", "null")], 403, "permission_error"),
        (
            "origin, a site",
            vec![("host", &ok_host), ("authorization", &bearer), ("origin", "https://evil.example")],
            403,
            "permission_error",
        ),
        ("origin empty", vec![("host", &ok_host), ("x-api-key", TOKEN), ("origin", "")], 403, "permission_error"),
        // The Host check comes first: a wrong Host with no token is 403, not 401.
        ("wrong host, no token", vec![("host", "evil.example")], 403, "permission_error"),
    ];

    for (what, headers, status, kind) in rows {
        let before = hs.fake.count();
        let mut hdrs: Vec<(String, String)> = headers.iter().map(|(k, v)| h(k, v)).collect();
        hdrs.push(h("content-type", "application/json"));
        let r = send(p, "POST", "/v1/messages", &hdrs, full(BODY)).await;
        if status == 200 {
            assert_eq!(r.status, 200, "{what}: {}", r.text());
            assert_eq!(hs.fake.count(), before + 1, "{what}: forwarded");
        } else {
            assert_anthropic_error(&r, status, kind);
            assert_eq!(hs.fake.count(), before, "{what}: nothing is forwarded");
        }
    }

    // The same checks hold on count_tokens.
    let r = send(p, "POST", "/v1/messages/count_tokens", &[h("host", &ok_host)], full(BODY)).await;
    assert_anthropic_error(&r, 401, "authentication_error");

    // The token command runs the same way as the key command: once, then held.
    assert_eq!(runs(&token_runs), 1, "the token command ran once for every request above");
    drop(hs);

    // A token command that fails: nothing can be checked, so nothing is forwarded.
    let hs = harness("auth-fail", ok_json, |cfg, helpers| {
        cfg.token_cmd = vec![script(helpers, "token-fail.sh", "exit 1").display().to_string()];
    })
    .await;
    let r = post(hs.port, "/v1/messages", BODY).await;
    assert_anthropic_error(&r, 502, "api_error");
    assert_eq!(r.header("x-should-retry").as_deref(), Some("false"));
    assert_eq!(hs.fake.count(), 0);
}
