//! AC 5 and 6: the key comes from a command, and no secret ever reaches the gateway's output.

mod common;

use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use hyper::body::Bytes;

const BODY: &[u8] = b"{\"model\":\"m\",\"messages\":[]}";

/// The status the fake upstream answers with: 401 for the keys listed, 200 otherwise.
fn refuse_keys(keys: &'static [&'static str]) -> impl Fn(&Seen) -> Reply + Send + Sync + 'static {
    move |s: &Seen| {
        let key = s.values("x-api-key").join(",");
        if keys.contains(&key.as_str()) {
            reply(401, &[("content-type", "application/json")], b"{\"type\":\"error\",\"error\":{\"type\":\"authentication_error\",\"message\":\"invalid x-api-key\"}}")
        } else {
            ok_json(s)
        }
    }
}

fn assert_helper_failure(r: &Resp, what: &str) {
    assert_anthropic_error(r, 502, "api_error");
    assert_eq!(r.header("x-should-retry").as_deref(), Some("false"), "{what}: the client is told not to retry");
}

#[tokio::test(flavor = "multi_thread")]
async fn key_from_command() {
    // First use, then held: ten requests at once run the command once.
    let hs = harness("key-once", ok_json, |_, _| {}).await;
    assert_eq!(runs(&hs.key_runs), 0, "nothing runs before the first request");
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let port = hs.port;
        tasks.push(tokio::spawn(async move { post(port, "/v1/messages", BODY).await.status }));
    }
    for t in tasks {
        assert_eq!(t.await.expect("request task"), 200);
    }
    assert_eq!(runs(&hs.key_runs), 1, "ten requests run the key command once");
    assert!(hs.fake.seen().iter().all(|s| s.values("x-api-key") == ["upstream-key-1"]));
    drop(hs);

    // After the cache time the command runs again.
    let hs = harness("key-ttl", ok_json, |cfg, _| cfg.key_cache = Some(1)).await;
    assert_eq!(post(hs.port, "/v1/messages", BODY).await.status, 200);
    assert_eq!(runs(&hs.key_runs), 1);
    tokio::time::sleep(Duration::from_millis(1600)).await;
    assert_eq!(post(hs.port, "/v1/messages", BODY).await.status, 200);
    assert_eq!(runs(&hs.key_runs), 2, "the command runs again after the cache time");
    assert_eq!(hs.fake.seen()[1].values("x-api-key"), ["upstream-key-2"]);
    drop(hs);

    // An upstream 401 runs it once more and retries once with the new key, same body.
    let hs = harness("key-401", refuse_keys(&["upstream-key-1"]), |_, _| {}).await;
    let r = post(hs.port, "/v1/messages", BODY).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(runs(&hs.key_runs), 2, "one more run after the 401");
    let seen = hs.fake.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].values("x-api-key"), ["upstream-key-1"]);
    assert_eq!(seen[1].values("x-api-key"), ["upstream-key-2"]);
    assert_eq!(seen[1].body, BODY);
    assert_eq!(post(hs.port, "/v1/messages", BODY).await.status, 200);
    assert_eq!(runs(&hs.key_runs), 2, "the new key is held");
    drop(hs);

    // Only once: a second 401 goes to the client as the upstream sent it.
    let hs = harness("key-401-twice", refuse_keys(&["upstream-key-1", "upstream-key-2"]), |_, _| {}).await;
    let r = post(hs.port, "/v1/messages", BODY).await;
    assert_eq!(r.status, 401);
    assert!(r.text().contains("invalid x-api-key"), "{}", r.text());
    assert_eq!(runs(&hs.key_runs), 2);
    assert_eq!(hs.fake.count(), 2, "one retry, no more");
    drop(hs);

    // An argument list, run without a shell; the config's env reaches it; stdout is trimmed.
    let hs = harness("key-args", ok_json, |cfg, helpers| {
        let out = helpers.join("args.out");
        let o = sh_quote(&out.display().to_string());
        let s = script(
            helpers,
            "args.sh",
            &format!(
                "printf '%s\\n' \"$#\" \"$@\" \"HUB=$HUB\" \"SVC=$AGENT_KEYCHAIN_SERVICE\" > {o}\nprintf ' \\t trimmed-key \\n\\n'"
            ),
        );
        cfg.key_cmd = vec![s.display().to_string(), "a b".into(), "$HOME".into(), "`id`".into(), "; echo x".into(), "*".into()];
        cfg.key_extra = "env = { HUB = \"/hub-test\", AGENT_KEYCHAIN_SERVICE = \"ade-test\" }\n".into();
    })
    .await;
    assert_eq!(post(hs.port, "/v1/messages", BODY).await.status, 200);
    let args = fs::read_to_string(hs.helpers.join("args.out")).expect("the helper ran");
    assert_eq!(args, "5\na b\n$HOME\n`id`\n; echo x\n*\nHUB=/hub-test\nSVC=ade-test\n");
    assert_eq!(hs.fake.seen()[0].values("x-api-key"), ["trimmed-key"]);
    drop(hs);

    // At most 4 KiB.
    let long = "k".repeat(4096);
    let hs = harness("key-4k", ok_json, |cfg, helpers| {
        cfg.key_cmd = vec![key_helper(helpers, "long.sh", &long).display().to_string()];
    })
    .await;
    assert_eq!(post(hs.port, "/v1/messages", BODY).await.status, 200);
    assert_eq!(hs.fake.seen()[0].values("x-api-key"), [long.clone()]);
    drop(hs);

    // A command that fails, times out, prints nothing or prints too much: a 502, nothing upstream.
    let too_long = format!("printf '%s\\n' {}", "k".repeat(4097));
    let failing: Vec<(&str, &str)> = vec![
        ("exit 1", "printf 'upstream-key\\n'; exit 1"),
        ("empty", "exit 0"),
        ("blank", "printf ' \\n\\t\\n'"),
        ("4097 bytes", &too_long),
        ("endless", "exec yes kkkkkkkk"),
        ("control byte", "printf 'abc\\001def\\n'"),
        ("not ascii", "printf 'abc\\303\\251\\n'"),
        ("inner space", "printf 'abc def\\n'"),
    ];
    for (what, body) in failing {
        let hs = harness("key-fail", ok_json, |cfg, helpers| {
            cfg.key_cmd = vec![script(helpers, "fail.sh", body).display().to_string()];
        })
        .await;
        let r = post(hs.port, "/v1/messages", BODY).await;
        assert_helper_failure(&r, what);
        assert_eq!(hs.fake.count(), 0, "{what}: nothing upstream");
    }

    // A missing or non-executable command.
    let hs = harness("key-missing", ok_json, |cfg, helpers| {
        cfg.key_cmd = vec![helpers.join("no-such-helper").display().to_string()];
    })
    .await;
    assert_helper_failure(&post(hs.port, "/v1/messages", BODY).await, "missing");
    assert_eq!(hs.fake.count(), 0);
    drop(hs);
    let hs = harness("key-noexec", ok_json, |cfg, helpers| {
        let p = helpers.join("noexec.sh");
        fs::write(&p, "#!/bin/sh\necho k\n").expect("write");
        cfg.key_cmd = vec![p.display().to_string()];
    })
    .await;
    assert_helper_failure(&post(hs.port, "/v1/messages", BODY).await, "not executable");
    assert_eq!(hs.fake.count(), 0);
    drop(hs);

    // Review finding F2: a failing run is shared. Requests that wait on it get its error, none runs the
    // command again for a short time (2 s), and then it runs again; a success is used as usual.
    let hs = harness("key-fail-shared", ok_json, |cfg, helpers| {
        let r = sh_quote(&helpers.join("flaky.runs").display().to_string());
        let body = format!(
            "echo run >> {r}\nn=$(wc -l < {r} | tr -d ' ')\nif [ \"$n\" -eq 1 ]; then sleep 1; exit 1; fi\nprintf 'upstream-key-%s\\n' \"$n\""
        );
        cfg.key_cmd = vec![script(helpers, "flaky.sh", &body).display().to_string()];
    })
    .await;
    let flaky_runs = hs.helpers.join("flaky.runs");
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let port = hs.port;
        tasks.push(tokio::spawn(async move { post(port, "/v1/messages", BODY).await }));
    }
    for t in tasks {
        assert_helper_failure(&t.await.expect("request task"), "a shared failure");
    }
    assert_eq!(runs(&flaky_runs), 1, "six requests during one failing run ran the command once");
    assert!(started.elapsed() < Duration::from_secs(3), "the waiters did not run it again: {:?}", started.elapsed());
    assert_helper_failure(&post(hs.port, "/v1/messages", BODY).await, "within the hold");
    assert_eq!(runs(&flaky_runs), 1, "a request right after the failure gets it too");
    assert_eq!(hs.fake.count(), 0);
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(post(hs.port, "/v1/messages", BODY).await.status, 200, "after the hold the command runs again");
    assert_eq!(runs(&flaky_runs), 2);
    assert_eq!(hs.fake.seen()[0].values("x-api-key"), ["upstream-key-2"]);
    drop(hs);

    // Review finding F3: a command that prints the key and exits, leaving a background process that
    // holds its output open, is done when it exits: the key is used at once, not after the time limit.
    let hs = harness("key-bg", ok_json, |cfg, helpers| {
        let pid = sh_quote(&helpers.join("bg.pid").display().to_string());
        cfg.key_cmd = vec![script(helpers, "bg.sh", &format!("printf 'bg-key\\n'\nsleep 40 &\necho $! > {pid}")).display().to_string()];
        cfg.key_timeout = Some(5);
    })
    .await;
    let started = Instant::now();
    let r = post(hs.port, "/v1/messages", BODY).await;
    let took = started.elapsed();
    if let Ok(pid) = fs::read_to_string(hs.helpers.join("bg.pid")) {
        let _ = std::process::Command::new("kill").arg(pid.trim()).stderr(std::process::Stdio::null()).status();
    }
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(took < Duration::from_secs(2), "the gateway waited for the background process: {took:?}");
    assert_eq!(hs.fake.seen()[0].values("x-api-key"), ["bg-key"]);
    drop(hs);

    // A command that hangs is stopped at the limit (3 s here; 10 s by default) and killed. It runs once
    // before, outside the gateway: macOS can take over a second to start a new script the first time, and
    // the limit would then stop it before it wrote its pid.
    let hs = harness("key-hang", ok_json, |cfg, helpers| {
        let pid = sh_quote(&helpers.join("hang.pid").display().to_string());
        cfg.key_cmd = vec![script(helpers, "hang.sh", &format!("[ \"$1\" = warm ] && exit 0\necho $$ > {pid}\nexec sleep 30")).display().to_string()];
        cfg.key_timeout = Some(3);
    })
    .await;
    let warm = std::process::Command::new(hs.helpers.join("hang.sh")).arg("warm").status().expect("warm run");
    assert!(warm.success() && !hs.helpers.join("hang.pid").exists());
    let started = Instant::now();
    let r = post(hs.port, "/v1/messages", BODY).await;
    assert_helper_failure(&r, "timeout");
    assert!(started.elapsed() < Duration::from_secs(10), "the limit held: {:?}", started.elapsed());
    assert_eq!(hs.fake.count(), 0);
    let pid = fs::read_to_string(hs.helpers.join("hang.pid")).expect("pid").trim().to_string();
    assert_gone(&pid, "the timed-out helper");
}

#[tokio::test(flavor = "multi_thread")]
async fn helper_run_outlives_its_client() {
    // A client that leaves does not cancel the run it started: the next request gets that run's key.
    let hs = harness("key-left", ok_json, slow_key(2)).await;
    let slow_runs = hs.helpers.join("slow.runs");
    start_and_leave(hs.port, &slow_runs).await;
    let r = post(hs.port, "/v1/messages", BODY).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(runs(&slow_runs), 1, "the run the first client started was used, not started again");
    assert_eq!(hs.fake.count(), 1, "nothing went upstream for the client that left");
    drop(hs);

    // Such a run does not outlive the gateway: SIGTERM ends both.
    let hs = harness("key-left-stop", ok_json, slow_key(30)).await;
    start_and_leave(hs.port, &hs.helpers.join("slow.runs")).await;
    let pid = fs::read_to_string(hs.helpers.join("slow.runs")).expect("pid").trim().to_string();
    assert!(alive(&pid), "the run goes on after its client left");
    let gw = hs.gw.pid().to_string();
    assert!(std::process::Command::new("kill").arg(&gw).status().expect("kill").success());
    assert_gone(&pid, "the helper of a stopped gateway");
}

fn alive(pid: &str) -> bool {
    std::process::Command::new("kill").args(["-0", pid]).stderr(std::process::Stdio::null()).status().expect("kill -0").success()
}

fn assert_gone(pid: &str, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while alive(pid) {
        assert!(Instant::now() < deadline, "{what} ({pid}) is still running");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A key helper that writes its pid as a line in `slow.runs`, then takes `secs` to print a key.
fn slow_key(secs: u32) -> impl FnOnce(&mut Cfg, &Path) {
    move |cfg, helpers| {
        let r = sh_quote(&helpers.join("slow.runs").display().to_string());
        // The shell prints the key into the pipe first and becomes the sleep, so a kill leaves no child.
        let body = format!("echo $$ >> {r}\nprintf 'slow-key\\n'\nexec sleep {secs}");
        cfg.key_cmd = vec![script(helpers, "slow.sh", &body).display().to_string()];
        cfg.key_timeout = Some(60);
    }
}

/// Sends a request, waits until it has started the helper, and closes the connection.
async fn start_and_leave(port: u16, runs_file: &Path) {
    use std::io::Write;
    let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let mut req = String::from("POST /v1/messages HTTP/1.1\r\n");
    for (k, v) in good_headers(port) {
        req += &format!("{k}: {v}\r\n");
    }
    req += &format!("content-length: {}\r\n\r\n", BODY.len());
    c.write_all(&[req.as_bytes(), BODY].concat()).expect("send");
    let deadline = Instant::now() + Duration::from_secs(10);
    while runs(runs_file) == 0 {
        assert!(Instant::now() < deadline, "the helper did not start");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(c);
    // Long enough for the gateway to see the close.
    tokio::time::sleep(Duration::from_millis(300)).await;
}

const KEY: &str = "sk-sentinel-KEY-7f3a9c2e51d84b06";
const PROMPT: &str = "sentinel-PROMPT-c41e9a7b20f3";
const LOCAL: &str = "sentinel-TOKEN-5d2b8e1f9a3c";

fn assert_clean(what: &str, text: &str) {
    for s in [KEY, PROMPT, LOCAL, "7f3a9c2e51d84b06", "c41e9a7b20f3", "5d2b8e1f9a3c"] {
        assert!(!text.contains(s), "{what} shows a secret ({s}): {text:?}");
    }
}

fn assert_no_files(run: &Path) {
    let files = files_under(run);
    for f in &files {
        let bytes = fs::read(f).unwrap_or_default();
        assert_clean(&format!("the file {}", f.display()), &String::from_utf8_lossy(&bytes));
    }
    assert!(files.is_empty(), "the gateway wrote files: {files:?}");
}

fn tok_headers(port: u16) -> Vec<(String, String)> {
    vec![
        h("host", &host(port)),
        h("x-api-key", LOCAL),
        h("authorization", &format!("Bearer {LOCAL}")),
        h("content-type", "application/json"),
        h("anthropic-version", "2023-06-01"),
    ]
}

type Streams = Arc<Mutex<VecDeque<tokio::sync::mpsc::Receiver<Bytes>>>>;

/// The fake echoes what it got, on purpose: the client may see it, the gateway's output may not.
fn echoing(streams: Streams) -> impl Fn(&Seen) -> Reply + Send + Sync + 'static {
    move |s: &Seen| echo_reply(s, &streams)
}

fn echo_reply(s: &Seen, streams: &Streams) -> Reply {
    let text = s.body_text();
    if text.contains("#stream") {
        let rx = streams.lock().expect("streams").pop_front().expect("a queued stream");
        return stream_reply(200, &[("content-type", "text/event-stream"), ("x-echo", KEY)], rx);
    }
    let mut echo = format!("{} {:?} ", s.uri, s.headers).into_bytes();
    echo.extend_from_slice(&s.body);
    if text.contains("#500") {
        reply(500, &[("content-type", "application/json")], &echo)
    } else if text.contains("#401") {
        reply(401, &[("www-authenticate", KEY)], &echo)
    } else if text.contains("#302") {
        reply(302, &[("location", &format!("http://127.0.0.1:9/{KEY}?p={PROMPT}"))], &echo)
    } else {
        reply(200, &[("content-type", "application/json"), ("x-echo", KEY)], &echo)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_secret_in_output() {
    let t = TempDir::new("nosecret");
    let helpers = t.sub("helpers");
    let run = t.sub("run");
    let token = script(&helpers, "token.sh", &format!("printf '%s\\n' {LOCAL} ; echo {LOCAL} >&2"));
    let key = script(&helpers, "key.sh", &format!("echo {KEY} >&2\nprintf '%s\\n' {KEY}"));
    let env = [("RUST_LOG", "trace"), ("RUST_BACKTRACE", "full"), ("ADE_LLM_GATEWAY_LOG", "trace")];
    let prompt_body = format!("{{\"model\":\"m\",\"messages\":[{{\"role\":\"user\",\"content\":\"{PROMPT}\"}}]}}");
    let body = |tag: &str| format!("{prompt_body}{tag}").into_bytes();

    // One gateway, every path.
    let streams: Streams = Arc::new(Mutex::new(VecDeque::new()));
    let fake = Fake::start(echoing(Arc::clone(&streams))).await;
    let port = free_port();
    let mut cfg = Cfg::new(port, &fake.url(), &key, &token);
    cfg.max_body = Some(4096);
    let config = cfg.write(&helpers.join("gateway.toml"));
    let gw = Gateway::start(&config, &run, port, &env);
    let p = port;

    let r = send(p, "POST", "/v1/messages", &tok_headers(p), full(&body(""))).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(fake.seen()[0].values("x-api-key"), [KEY], "the sentinel key is the one in use");
    for tag in ["#500", "#401", "#302"] {
        let r = send(p, "POST", "/v1/messages", &tok_headers(p), full(&body(tag))).await;
        assert!(r.status >= 400, "{tag}: {}", r.status);
    }
    // A stream the client leaves in the middle.
    let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(4);
    streams.lock().expect("streams").push_back(rx);
    let event = format!("event: content_block_delta\ndata: {{\"text\":\"{PROMPT} {KEY}\"}}\n\n");
    tx.send(Bytes::from(event.clone())).await.expect("send");
    let mut s = open_stream_with(p, "/v1/messages", &tok_headers(p), &body("#stream")).await;
    assert_eq!(s.read_at_least(event.len(), Duration::from_secs(5)).await, event.as_bytes());
    s.disconnect();
    tokio::time::timeout(Duration::from_secs(5), tx.closed()).await.expect("the upstream stream is dropped");

    // Refusals by the gateway itself: their bodies hold no secret either.
    let mut big = body("");
    big.resize(5000, b'x');
    let wrong_key = vec![h("host", &host(p)), h("x-api-key", KEY)];
    let wrong_bearer = vec![h("host", &host(p)), h("authorization", &format!("Bearer {PROMPT}"))];
    let bad_host = vec![h("host", PROMPT), h("x-api-key", LOCAL)];
    let origin = vec![h("host", &host(p)), h("x-api-key", LOCAL), h("origin", &format!("http://{PROMPT}"))];
    let refusals: Vec<(&str, &str, Vec<(String, String)>, Vec<u8>)> = vec![
        ("POST", "/v1/messages", tok_headers(p), big),
        ("POST", "/v1/messages", wrong_key, body("")),
        ("POST", "/v1/messages", wrong_bearer, body("")),
        ("POST", "/v1/messages", bad_host, body("")),
        ("POST", "/v1/messages", origin, body("")),
        ("POST", "/v1/sentinel-PROMPT-c41e9a7b20f3", tok_headers(p), body("")),
        ("GET", "/v1/messages?q=sentinel-PROMPT-c41e9a7b20f3", tok_headers(p), Vec::new()),
    ];
    for (method, path, headers, b) in refusals {
        let r = send(p, method, path, &headers, full(&b)).await;
        assert!(r.status >= 400);
        assert_clean(&format!("the {} refusal body", r.status), &r.text());
        for (n, v) in &r.headers {
            assert_clean(&format!("the refusal header {n}"), &String::from_utf8_lossy(v.as_bytes()));
        }
    }
    let out = gw.stop();
    assert_clean("stdout", &String::from_utf8_lossy(&out.stdout));
    assert_clean("stderr", &String::from_utf8_lossy(&out.stderr));
    assert_no_files(&run);

    // Error paths: an unreachable upstream, and helpers that fail after printing the secret to stderr.
    let dead = free_port();
    let fail_key = script(&helpers, "fail-key.sh", &format!("echo {KEY} >&2\nprintf '%s\\n' {KEY}\nexit 3"));
    for (base, key_cmd) in [(format!("http://127.0.0.1:{dead}"), &key), (fake.url(), &fail_key)] {
        let port = free_port();
        let config = Cfg::new(port, &base, key_cmd, &token).write(&helpers.join("gateway.toml"));
        let gw = Gateway::start(&config, &run, port, &env);
        let r = send(port, "POST", "/v1/messages", &tok_headers(port), full(&body(""))).await;
        assert_eq!(r.status, 502);
        assert_clean("the 502 body", &r.text());
        let out = gw.stop();
        assert_clean("stdout", &String::from_utf8_lossy(&out.stdout));
        assert_clean("stderr", &String::from_utf8_lossy(&out.stderr));
    }
    let fail_token = script(&helpers, "fail-token.sh", &format!("echo {LOCAL} >&2\nexit 1"));
    let port = free_port();
    let config = Cfg::new(port, &fake.url(), &key, &fail_token).write(&helpers.join("gateway.toml"));
    let gw = Gateway::start(&config, &run, port, &env);
    let r = send(port, "POST", "/v1/messages", &tok_headers(port), full(&body(""))).await;
    assert_eq!(r.status, 502);
    assert_clean("the 502 body", &r.text());
    let out = gw.stop();
    assert_clean("stderr", &String::from_utf8_lossy(&out.stderr));
    assert_no_files(&run);

    // A key-like field is refused at load, by name, without its value.
    let k = toml_str(KEY);
    let key_like: Vec<(&str, Cfg)> = vec![
        ("api_key", cfg.clone().top(&format!("api_key = {k}"))),
        ("apikey", cfg.clone().top(&format!("apikey = {k}"))),
        ("key", cfg.clone().top(&format!("key = {k}"))),
        ("secret", cfg.clone().top(&format!("secret = {k}"))),
        ("password", cfg.clone().top(&format!("password = {k}"))),
        ("token", {
            let mut c = cfg.clone();
            c.token_table = false;
            c.top(&format!("token = {k}"))
        }),
        ("upstream_token", cfg.clone().top(&format!("upstream_token = {k}"))),
        ("anthropic-api-key", cfg.clone().top(&format!("anthropic-api-key = {k}"))),
        ("ANTHROPIC_AUTH_TOKEN", cfg.clone().top(&format!("ANTHROPIC_AUTH_TOKEN = {k}"))),
        ("client_secret", cfg.clone().top(&format!("client_secret = {k}"))),
        ("credentials", cfg.clone().top(&format!("credentials = {k}"))),
        ("upstream.api_key", {
            let mut c = cfg.clone();
            c.upstream_extra = format!("api_key = {k}\n");
            c
        }),
        ("upstream.key", {
            let mut c = cfg.clone();
            c.key_table = false;
            c.upstream_extra = format!("key = {k}\n");
            c
        }),
        ("upstream.password", {
            let mut c = cfg.clone();
            c.upstream_extra = format!("password = {k}\n");
            c
        }),
        ("upstream.key.secret", {
            let mut c = cfg.clone();
            c.key_extra = format!("secret = {k}\n");
            c
        }),
        ("token.token", {
            let mut c = cfg.clone();
            c.token_extra = format!("token = {k}\n");
            c
        }),
        ("API_KEY", {
            let mut c = cfg.clone();
            c.key_extra = format!("env = {{ API_KEY = {k} }}\n");
            c
        }),
        ("DEEPSEEK_API_KEY", {
            let mut c = cfg.clone();
            c.token_extra = format!("env = {{ DEEPSEEK_API_KEY = {k} }}\n");
            c
        }),
        ("auth_token", {
            let mut c = cfg.clone();
            c.top_extra = format!("[extra]\nauth_token = {k}\n");
            c
        }),
        ("password", {
            let mut c = cfg.clone();
            c.upstream_extra = format!("headers = {{ password = {k} }}\n");
            c
        }),
        ("secret", cfg.clone().top(&format!("list = [{{ secret = {k} }}]"))),
    ];
    for (field, c) in key_like {
        let config = c.write(&helpers.join("gateway.toml"));
        let exit = run_to_exit(&config, &run, &[], &env);
        assert_eq!(exit.code, Some(2), "{field}: {exit:?}");
        assert_one_line(&exit.stderr);
        assert!(exit.stderr.contains(field), "the refusal names {field}: {:?}", exit.stderr);
        assert_clean("the refusal", &format!("{}{}", exit.stdout, exit.stderr));
    }

    // Other refusals never echo what they refuse either.
    let invalid: Vec<String> = vec![
        format!("{}api_key = \"{KEY}\n", cfg.render()),
        format!("{}\n[[upstream]\nname = {k}\n", cfg.render()),
        format!("listen_port = {k}\n"),
        cfg.render().replace(&toml_str(&fake.url()), &toml_str(&format!("https://user:{KEY}@api.example.com/"))),
        cfg.render().replace(&toml_str(&fake.url()), &toml_str(&format!("https://api.example.com/?key={KEY}"))),
        cfg.render().replace(&toml_str(&fake.url()), &toml_str(&format!("http://{PROMPT}.example.com/"))),
        cfg.render().replace("name = \"first\"", &format!("name = {k}")),
        cfg.render().replace("listen_port", &format!("listen_port = 1\n{PROMPT}")),
    ];
    for text in invalid {
        let path = helpers.join("gateway.toml");
        fs::write(&path, &text).expect("write config");
        let exit = run_to_exit(&path, &run, &[], &env);
        assert_eq!(exit.code, Some(2), "{text}: {exit:?}");
        assert_one_line(&exit.stderr);
        assert_clean("the refusal", &format!("{}{}", exit.stdout, exit.stderr));
    }
    assert_no_files(&run);
}
