//! The test harness. Everything here is local: an in-process fake upstream (hyper), fake helper
//! scripts in a temp dir, the real gateway binary on a free loopback port, and a small HTTP/1.1
//! client. No real key, no real vendor, no real home directory.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::convert::Infallible;
use std::fs;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpListener as StdListener, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use http_body_util::BodyExt;
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::{HeaderMap, Request, Response};
use hyper_util::rt::TokioIo;
use tokio::sync::mpsc;

pub const BIN: &str = env!("CARGO_BIN_EXE_ade-llm-gateway");
pub const TOKEN: &str = "local-token-0123456789abcdef";

// ---------------------------------------------------------------- temp dirs and helper scripts

/// A temp dir under the system temp dir, removed when dropped.
pub struct TempDir {
    pub path: PathBuf,
}

impl TempDir {
    pub fn new(tag: &str) -> TempDir {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
        let path = std::env::temp_dir().join(format!("ade-gw-{tag}-{}-{n}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp dir");
        TempDir { path: path.canonicalize().expect("canonical temp dir") }
    }

    pub fn sub(&self, name: &str) -> PathBuf {
        let p = self.path.join(name);
        fs::create_dir_all(&p).expect("create sub dir");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Writes an executable `#!/bin/sh` script.
pub fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write script");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod script");
    path
}

/// The local-token helper: prints `token`.
pub fn token_helper_with(dir: &Path, token: &str) -> PathBuf {
    script(dir, "token.sh", &format!("printf '%s\\n' {}", sh_quote(token)))
}

pub fn token_helper(dir: &Path) -> PathBuf {
    token_helper_with(dir, TOKEN)
}

/// A key helper that prints a fixed key.
pub fn key_helper(dir: &Path, name: &str, key: &str) -> PathBuf {
    script(dir, name, &format!("printf '%s\\n' {}", sh_quote(key)))
}

/// A key helper that counts its runs in `<dir>/<name>.runs` and prints `<prefix>-<run number>`.
pub fn counting_key_helper(dir: &Path, name: &str, prefix: &str) -> (PathBuf, PathBuf) {
    let runs = dir.join(format!("{name}.runs"));
    let r = sh_quote(&runs.display().to_string());
    let body = format!("echo run >> {r}\nn=$(wc -l < {r} | tr -d ' ')\nprintf '%s-%s\\n' {} \"$n\"", sh_quote(prefix));
    (script(dir, name, &body), runs)
}

/// How many times a counting helper ran.
pub fn runs(file: &Path) -> usize {
    fs::read_to_string(file).map(|s| s.lines().count()).unwrap_or(0)
}

pub fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0").expect("free port").local_addr().expect("local addr").port()
}

/// This machine's address on its default route, if it has one. A UDP `connect` sends no packet.
pub fn lan_ip() -> Option<IpAddr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    let ip = s.local_addr().ok()?.ip();
    if ip.is_loopback() || ip.is_unspecified() { None } else { Some(ip) }
}

pub fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(files_under(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

// ---------------------------------------------------------------- config

pub fn toml_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn toml_list(items: &[String]) -> String {
    format!("[{}]", items.iter().map(|s| toml_str(s)).collect::<Vec<_>>().join(", "))
}

/// A gateway config, rendered to TOML. The `*_extra` strings are raw TOML lines placed in that
/// section; `token_table` / `key_table` false leave the table out (to put a value there instead).
#[derive(Clone, Debug)]
pub struct Cfg {
    pub port: u16,
    pub base_url: String,
    pub auth_header: Option<String>,
    pub key_cmd: Vec<String>,
    pub key_timeout: Option<u64>,
    pub key_cache: Option<u64>,
    pub key_extra: String,
    pub key_table: bool,
    pub token_cmd: Vec<String>,
    pub token_extra: String,
    pub token_table: bool,
    pub max_body: Option<u64>,
    pub top_extra: String,
    pub upstream_extra: String,
}

impl Cfg {
    pub fn new(port: u16, base_url: &str, key: &Path, token: &Path) -> Cfg {
        Cfg {
            port,
            base_url: base_url.to_string(),
            auth_header: None,
            key_cmd: vec![key.display().to_string()],
            key_timeout: None,
            key_cache: None,
            key_extra: String::new(),
            key_table: true,
            token_cmd: vec![token.display().to_string()],
            token_extra: String::new(),
            token_table: true,
            max_body: None,
            top_extra: String::new(),
            upstream_extra: String::new(),
        }
    }

    pub fn top(mut self, line: &str) -> Cfg {
        self.top_extra.push_str(line);
        self.top_extra.push('\n');
        self
    }

    pub fn render(&self) -> String {
        let mut s = format!("listen_port = {}\n", self.port);
        if let Some(m) = self.max_body {
            s += &format!("max_body_bytes = {m}\n");
        }
        s += &self.top_extra;
        if self.token_table {
            s += &format!("\n[token]\ncommand = {}\n", toml_list(&self.token_cmd));
            s += &self.token_extra;
        }
        s += &format!("\n[[upstream]]\nname = \"first\"\nbase_url = {}\n", toml_str(&self.base_url));
        if let Some(a) = &self.auth_header {
            s += &format!("auth_header = {}\n", toml_str(a));
        }
        if let Some(c) = self.key_cache {
            s += &format!("key_cache_seconds = {c}\n");
        }
        s += &self.upstream_extra;
        if self.key_table {
            s += &format!("\n[upstream.key]\ncommand = {}\n", toml_list(&self.key_cmd));
            if let Some(t) = self.key_timeout {
                s += &format!("timeout_seconds = {t}\n");
            }
            s += &self.key_extra;
        }
        s
    }

    pub fn write(&self, path: &Path) -> PathBuf {
        fs::write(path, self.render()).expect("write config");
        path.to_path_buf()
    }
}

// ---------------------------------------------------------------- the gateway process

fn gateway_command(config: &Path, run_dir: &Path, extra_args: &[&str], env: &[(&str, &str)]) -> Command {
    let mut c = Command::new(BIN);
    c.arg("--config").arg(config).args(extra_args);
    controlled(c, run_dir, env)
}

fn controlled(mut c: Command, run_dir: &Path, env: &[(&str, &str)]) -> Command {
    // A controlled environment: the run dir is the home, the temp dir and the working dir.
    c.env_clear();
    c.env("PATH", std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()));
    c.env("HOME", run_dir);
    c.env("TMPDIR", run_dir);
    for (k, v) in env {
        c.env(k, v);
    }
    c.current_dir(run_dir);
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    c
}

fn drain(mut pipe: impl Read + Send + 'static, into: Arc<Mutex<Vec<u8>>>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => into.lock().expect("output lock").extend_from_slice(&buf[..n]),
            }
        }
    })
}

/// Captured output of a gateway process.
#[derive(Debug, Default)]
pub struct Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// A running gateway. Killed when dropped.
pub struct Gateway {
    child: Option<Child>,
    pub port: u16,
    out: Arc<Mutex<Vec<u8>>>,
    err: Arc<Mutex<Vec<u8>>>,
    readers: Vec<JoinHandle<()>>,
}

impl Gateway {
    /// Starts the binary and waits for its `listening on 127.0.0.1:<port>` line.
    pub fn start(config: &Path, run_dir: &Path, port: u16, env: &[(&str, &str)]) -> Gateway {
        Gateway::launch(gateway_command(config, run_dir, &[], env), port)
    }

    /// Starts the binary with its open-file limit lowered to `limit` (`ulimit -n` in /bin/sh, then exec,
    /// so the pid is the gateway's).
    pub fn start_with_fd_limit(config: &Path, run_dir: &Path, port: u16, limit: u32) -> Gateway {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "ulimit -n \"$1\" && shift && exec \"$@\"", "sh", &limit.to_string(), BIN, "--config"]).arg(config);
        Gateway::launch(controlled(c, run_dir, &[]), port)
    }

    pub fn pid(&self) -> u32 {
        self.child.as_ref().expect("child").id()
    }

    fn launch(mut command: Command, port: u16) -> Gateway {
        let mut child = command.spawn().expect("spawn the gateway");
        let out = Arc::new(Mutex::new(Vec::new()));
        let err = Arc::new(Mutex::new(Vec::new()));
        let readers = vec![
            drain(child.stdout.take().expect("stdout"), Arc::clone(&out)),
            drain(child.stderr.take().expect("stderr"), Arc::clone(&err)),
        ];
        let mut gw = Gateway { child: Some(child), port, out, err, readers };
        let want = format!("listening on 127.0.0.1:{port}");
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if gw.stderr().contains(&want) {
                return gw;
            }
            if let Some(status) = gw.child.as_mut().expect("child").try_wait().expect("try_wait") {
                std::thread::sleep(Duration::from_millis(50));
                panic!("the gateway exited ({status}) before listening: {}", gw.stderr());
            }
            if Instant::now() > deadline {
                panic!("the gateway did not start: {}", gw.stderr());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.out.lock().expect("lock")).into_owned()
    }

    pub fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.err.lock().expect("lock")).into_owned()
    }

    /// Stops the gateway and returns everything it printed.
    pub fn stop(mut self) -> Output {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        for r in std::mem::take(&mut self.readers) {
            let _ = r.join();
        }
        Output { stdout: self.out.lock().expect("lock").clone(), stderr: self.err.lock().expect("lock").clone() }
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[derive(Debug)]
pub struct Exit {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Runs the binary and waits for it to exit (it is expected to refuse).
pub fn run_to_exit(config: &Path, run_dir: &Path, extra_args: &[&str], env: &[(&str, &str)]) -> Exit {
    let mut child = gateway_command(config, run_dir, extra_args, env).spawn().expect("spawn the gateway");
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(s) = child.try_wait().expect("try_wait") {
            break s;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the gateway did not exit: config {}", config.display());
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut stdout = String::new();
    let mut stderr = String::new();
    child.stdout.take().expect("stdout").read_to_string(&mut stdout).expect("read stdout");
    child.stderr.take().expect("stderr").read_to_string(&mut stderr).expect("read stderr");
    Exit { code: status.code(), stdout, stderr }
}

pub fn assert_one_line(s: &str) {
    assert!(s.ends_with('\n') && s.matches('\n').count() == 1, "expected exactly one line, got {s:?}");
}

// ---------------------------------------------------------------- bodies

/// A body for the fake upstream's replies and for the test client's requests.
pub enum TestBody {
    Full(Option<Bytes>),
    Chunks(VecDeque<Bytes>),
    Channel(mpsc::Receiver<Bytes>),
}

impl Body for TestBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.get_mut() {
            TestBody::Full(b) => Poll::Ready(b.take().map(|b| Ok(Frame::data(b)))),
            TestBody::Chunks(q) => Poll::Ready(q.pop_front().map(|b| Ok(Frame::data(b)))),
            TestBody::Channel(rx) => rx.poll_recv(cx).map(|o| o.map(|b| Ok(Frame::data(b)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, TestBody::Full(None))
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            TestBody::Full(Some(b)) => SizeHint::with_exact(b.len() as u64),
            TestBody::Full(None) => SizeHint::with_exact(0),
            _ => SizeHint::default(),
        }
    }
}

pub fn full(b: &[u8]) -> TestBody {
    TestBody::Full(Some(Bytes::copy_from_slice(b)))
}

/// A body sent with `transfer-encoding: chunked` (no content-length).
pub fn chunked(parts: &[&[u8]]) -> TestBody {
    TestBody::Chunks(parts.iter().map(|p| Bytes::copy_from_slice(p)).collect())
}

// ---------------------------------------------------------------- the fake upstream

/// One request as the fake upstream saw it.
#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    pub uri: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

impl Seen {
    pub fn values(&self, name: &str) -> Vec<String> {
        self.headers.iter().filter(|(n, _)| n == name).map(|(_, v)| String::from_utf8_lossy(v).into_owned()).collect()
    }

    pub fn has(&self, name: &str) -> bool {
        self.headers.iter().any(|(n, _)| n == name)
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

pub type Reply = Response<TestBody>;

pub fn reply(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Reply {
    let mut b = Response::builder().status(status);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(full(body)).expect("reply")
}

pub fn stream_reply(status: u16, headers: &[(&str, &str)], rx: mpsc::Receiver<Bytes>) -> Reply {
    let mut b = Response::builder().status(status);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(TestBody::Channel(rx)).expect("stream reply")
}

pub fn ok_json(_: &Seen) -> Reply {
    reply(200, &[("content-type", "application/json")], b"{\"ok\":true}")
}

/// An Anthropic-compatible upstream that lives in the test process.
pub struct Fake {
    pub addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    conns: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Fake {
    pub async fn start<F>(handler: F) -> Fake
    where
        F: Fn(&Seen) -> Reply + Send + Sync + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("fake upstream bind");
        let addr = listener.local_addr().expect("fake upstream addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let conns = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(handler);
        let (seen2, conns2) = (Arc::clone(&seen), Arc::clone(&conns));
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { continue };
                conns2.fetch_add(1, Ordering::SeqCst);
                let (seen, handler) = (Arc::clone(&seen2), Arc::clone(&handler));
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                        let (seen, handler) = (Arc::clone(&seen), Arc::clone(&handler));
                        async move {
                            let (parts, body) = req.into_parts();
                            let body = body.collect().await.map(|c| c.to_bytes().to_vec()).unwrap_or_default();
                            let s = Seen {
                                method: parts.method.to_string(),
                                uri: parts.uri.to_string(),
                                headers: parts
                                    .headers
                                    .iter()
                                    .map(|(n, v)| (n.as_str().to_string(), v.as_bytes().to_vec()))
                                    .collect(),
                                body,
                            };
                            seen.lock().expect("seen lock").push(s.clone());
                            Ok::<_, Infallible>(handler(&s))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
                });
            }
        });
        Fake { addr, seen, conns, task }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().expect("seen lock").clone()
    }

    pub fn count(&self) -> usize {
        self.seen.lock().expect("seen lock").len()
    }

    pub fn connections(&self) -> usize {
        self.conns.load(Ordering::SeqCst)
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A listener that only counts connections: it must never see one.
pub struct Decoy {
    pub port: u16,
    count: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Decoy {
    pub async fn start() -> Decoy {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("decoy bind");
        let port = listener.local_addr().expect("decoy addr").port();
        let count = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&count);
        let task = tokio::spawn(async move {
            loop {
                if listener.accept().await.is_ok() {
                    c.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        Decoy { port, count, task }
    }

    pub fn count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }
}

impl Drop for Decoy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// ---------------------------------------------------------------- the client

pub struct Resp {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn header(&self, name: &str) -> Option<String> {
        self.headers.get(name).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
    }
}

pub fn host(port: u16) -> String {
    format!("127.0.0.1:{port}")
}

pub fn h(name: &str, value: &str) -> (String, String) {
    (name.to_string(), value.to_string())
}

/// What Claude Code sends: the Host, the local token, a JSON content type and the API version.
pub fn good_headers(port: u16) -> Vec<(String, String)> {
    vec![
        h("host", &host(port)),
        h("x-api-key", TOKEN),
        h("content-type", "application/json"),
        h("anthropic-version", "2023-06-01"),
    ]
}

async fn open(port: u16, method: &str, path: &str, headers: &[(String, String)], body: TestBody) -> (Response<Incoming>, tokio::task::JoinHandle<()>) {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("connect to the gateway");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.expect("client handshake");
    let conn = tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut b = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        b = b.header(k.as_str(), v.as_str());
    }
    let resp = tokio::time::timeout(Duration::from_secs(20), sender.send_request(b.body(body).expect("request")))
        .await
        .expect("the gateway's response head did not arrive in time")
        .expect("response from the gateway");
    (resp, conn)
}

/// Sends one request on a fresh connection with exactly these headers.
pub async fn send(port: u16, method: &str, path: &str, headers: &[(String, String)], body: TestBody) -> Resp {
    let (resp, conn) = open(port, method, path, headers, body).await;
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = tokio::time::timeout(Duration::from_secs(20), resp.into_body().collect())
        .await
        .expect("the response body did not end in time")
        .expect("response body")
        .to_bytes()
        .to_vec();
    conn.abort();
    Resp { status, headers, body }
}

pub async fn post(port: u16, path: &str, body: &[u8]) -> Resp {
    send(port, "POST", path, &good_headers(port), full(body)).await
}

/// A response whose body is read frame by frame.
pub struct Stream {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Incoming,
    conn: tokio::task::JoinHandle<()>,
}

impl Stream {
    pub async fn read_at_least(&mut self, n: usize, within: Duration) -> Vec<u8> {
        let mut got = Vec::new();
        let deadline = tokio::time::Instant::now() + within;
        while got.len() < n {
            match tokio::time::timeout_at(deadline, self.body.frame()).await {
                Err(_) => panic!("only {} of {n} bytes arrived in time: {:?}", got.len(), String::from_utf8_lossy(&got)),
                Ok(None) => break,
                Ok(Some(Err(e))) => panic!("stream error: {e}"),
                Ok(Some(Ok(f))) => {
                    if let Ok(d) = f.into_data() {
                        got.extend_from_slice(&d);
                    }
                }
            }
        }
        got
    }

    pub async fn read_to_end(&mut self, within: Duration) -> Vec<u8> {
        let mut got = Vec::new();
        let deadline = tokio::time::Instant::now() + within;
        loop {
            match tokio::time::timeout_at(deadline, self.body.frame()).await {
                Err(_) => panic!("the stream did not end in time"),
                Ok(None) => return got,
                Ok(Some(Err(e))) => panic!("stream error: {e}"),
                Ok(Some(Ok(f))) => {
                    if let Ok(d) = f.into_data() {
                        got.extend_from_slice(&d);
                    }
                }
            }
        }
    }

    /// Closes the client's connection, as a client that goes away would.
    pub fn disconnect(self) {
        drop(self.body);
        self.conn.abort();
    }
}

pub async fn open_stream(port: u16, path: &str, body: &[u8]) -> Stream {
    open_stream_with(port, path, &good_headers(port), body).await
}

pub async fn open_stream_with(port: u16, path: &str, headers: &[(String, String)], body: &[u8]) -> Stream {
    let (resp, conn) = open(port, "POST", path, headers, full(body)).await;
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    Stream { status, headers, body: resp.into_body(), conn }
}

/// Asserts the body is `{"type":"error","error":{"type":"<kind>","message":"..."}}`.
pub fn assert_anthropic_error(r: &Resp, status: u16, kind: &str) {
    let text = r.text();
    assert_eq!(r.status, status, "status; body: {text}");
    let prefix = format!("{{\"type\":\"error\",\"error\":{{\"type\":\"{kind}\",\"message\":\"");
    assert!(text.starts_with(&prefix) && text.ends_with("\"}}"), "not an Anthropic error of type {kind}: {text}");
    assert_eq!(r.header("content-type").as_deref(), Some("application/json"), "error content-type");
}

// ---------------------------------------------------------------- one gateway in front of one fake

pub struct Harness {
    pub t: TempDir,
    pub helpers: PathBuf,
    pub run: PathBuf,
    pub fake: Fake,
    pub gw: Gateway,
    pub port: u16,
    pub key_runs: PathBuf,
    pub cfg: Cfg,
}

/// A fake upstream, a counting key helper (keys `upstream-key-<n>`), the token helper, and the
/// gateway in front of them. `tweak` may change the config and write more scripts in `helpers`.
pub async fn harness_env<F>(tag: &str, handler: F, tweak: impl FnOnce(&mut Cfg, &Path), env: &[(&str, &str)]) -> Harness
where
    F: Fn(&Seen) -> Reply + Send + Sync + 'static,
{
    let t = TempDir::new(tag);
    let helpers = t.sub("helpers");
    let run = t.sub("run");
    let fake = Fake::start(handler).await;
    let token = token_helper(&helpers);
    let (key, key_runs) = counting_key_helper(&helpers, "key.sh", "upstream-key");
    let port = free_port();
    let mut cfg = Cfg::new(port, &fake.url(), &key, &token);
    tweak(&mut cfg, &helpers);
    let path = cfg.write(&helpers.join("gateway.toml"));
    let gw = Gateway::start(&path, &run, cfg.port, env);
    let port = cfg.port;
    Harness { t, helpers, run, fake, gw, port, key_runs, cfg }
}

pub async fn harness<F>(tag: &str, handler: F, tweak: impl FnOnce(&mut Cfg, &Path)) -> Harness
where
    F: Fn(&Seen) -> Reply + Send + Sync + 'static,
{
    harness_env(tag, handler, tweak, &[]).await
}
