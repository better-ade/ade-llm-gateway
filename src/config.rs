//! The config file: TOML, read by hand into types. It names commands, never keys. A refusal message
//! names the field and never shows a value; a field name is shown only when it is plainly a name.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Duration;

use hyper::http::uri::PathAndQuery;
use rustls::pki_types::ServerName;
use toml::{Table, Value};

use crate::secret::Helper;

pub const DEFAULT_PORT: u16 = 4141;
pub const DEFAULT_MAX_BODY: u64 = 32 * 1024 * 1024;
pub const DEFAULT_TIMEOUT_SECONDS: i64 = 10;
pub const DEFAULT_CACHE_SECONDS: i64 = 300;
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Https,
    Http,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthHeader {
    XApiKey,
    Bearer,
}

/// A helper command and how long its secret is held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub helper: Helper,
    pub cache: Duration,
}

#[derive(Clone, Debug)]
pub struct Upstream {
    pub scheme: Scheme,
    /// The host to connect to: an IP literal (no brackets) or a DNS name.
    pub host: String,
    pub port: u16,
    /// The Host header: the host (IPv6 in brackets) and the port unless it is the scheme's default.
    pub authority: String,
    /// The path before `/v1/...`, without a trailing slash; may be empty.
    pub base_path: String,
    pub server_name: ServerName<'static>,
    pub auth: AuthHeader,
    pub key: Source,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub port: u16,
    pub max_body: u64,
    pub token: Source,
    pub upstream: Upstream,
}

/// Reads and checks the config file.
pub fn load(path: &Path) -> Result<Config, String> {
    let meta = std::fs::metadata(path).map_err(|_| "cannot read the config file".to_string())?;
    if meta.len() > MAX_CONFIG_BYTES {
        return Err("the config file is over 1 MiB".into());
    }
    let text = std::fs::read_to_string(path).map_err(|_| "cannot read the config file as UTF-8 text".to_string())?;
    parse(&text)
}

pub fn parse(text: &str) -> Result<Config, String> {
    let doc: Table = text.parse().map_err(|e: toml::de::Error| match e.span() {
        Some(span) => format!("the config is not valid TOML (line {})", text[..span.start.min(text.len())].matches('\n').count() + 1),
        None => "the config is not valid TOML".to_string(),
    })?;
    scan_key_like(&doc, &mut Vec::new())?;
    only(&doc, &[], &["listen_port", "listen_address", "max_body_bytes", "token", "upstream"])?;

    if let Some(v) = doc.get("listen_address")
        && v.as_str() != Some("127.0.0.1")
    {
        return Err("listen_address can only be 127.0.0.1: the gateway listens on loopback only".into());
    }
    let port = int(&doc, "listen_port", "listen_port", 1, 65535, i64::from(DEFAULT_PORT))? as u16;
    let max_body = int(&doc, "max_body_bytes", "max_body_bytes", 1, 1 << 30, DEFAULT_MAX_BODY as i64)? as u64;

    let token = doc.get("token").ok_or("the config needs a [token] table")?;
    let token = token.as_table().ok_or("token must be a table")?;
    only(token, &["token"], &["command", "env", "timeout_seconds", "cache_seconds"])?;
    let token = Source { helper: helper(token, "token")?, cache: secs(token, "cache_seconds", "token.cache_seconds")? };

    let ups = doc.get("upstream").ok_or("the config needs one [[upstream]]")?;
    let ups = ups.as_array().ok_or("upstream must be an array of tables ([[upstream]])")?;
    if ups.len() != 1 {
        return Err("the config needs exactly one [[upstream]] in this version".into());
    }
    let up = ups[0].as_table().ok_or("upstream must be an array of tables ([[upstream]])")?;
    only(up, &["upstream"], &["name", "base_url", "auth_header", "key_cache_seconds", "key"])?;
    let name = string(up, "name", "upstream.name")?;
    if name.is_empty()
        || name.len() > 32
        || !name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        || !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err("upstream.name must be 1 to 32 of a-z, 0-9, - and _, starting with a letter or digit".into());
    }
    let auth = match up.get("auth_header") {
        None => AuthHeader::XApiKey,
        Some(v) => match v.as_str() {
            Some("x-api-key") => AuthHeader::XApiKey,
            Some("bearer") => AuthHeader::Bearer,
            _ => return Err("upstream.auth_header must be \"x-api-key\" or \"bearer\"".into()),
        },
    };
    let key = up.get("key").ok_or("upstream needs a [upstream.key] table")?;
    let key = key.as_table().ok_or("upstream.key must be a table")?;
    only(key, &["upstream", "key"], &["command", "env", "timeout_seconds"])?;
    let key = Source { helper: helper(key, "upstream.key")?, cache: secs(up, "key_cache_seconds", "upstream.key_cache_seconds")? };
    let url = string(up, "base_url", "upstream.base_url")?;
    let base = base_url(url)?;

    Ok(Config {
        port,
        max_body,
        token,
        upstream: Upstream {
            scheme: base.scheme,
            host: base.host,
            port: base.port,
            authority: base.authority,
            base_path: base.path,
            server_name: base.server_name,
            auth,
            key,
        },
    })
}

// ------------------------------------------------------------------ names

/// Splits a name into lowercase words at `_`, `-`, `.`, spaces and lowerUpper changes, digits dropped
/// from the end of each word.
fn words(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if matches!(c, '_' | '-' | '.' | ' ') {
            out.push(std::mem::take(&mut cur));
            prev_lower = false;
            continue;
        }
        if c.is_uppercase() && prev_lower {
            out.push(std::mem::take(&mut cur));
        }
        prev_lower = c.is_lowercase() || c.is_ascii_digit();
        cur.extend(c.to_lowercase());
    }
    out.push(cur);
    out.into_iter().map(|w| w.trim_end_matches(|c: char| c.is_ascii_digit()).to_string()).filter(|w| !w.is_empty()).collect()
}

const KEY_WORDS: &[&str] = &[
    "key",
    "keys",
    "apikey",
    "apikeys",
    "token",
    "tokens",
    "secret",
    "secrets",
    "password",
    "passwords",
    "passwd",
    "passphrase",
    "credential",
    "credentials",
];

fn key_like(name: &str) -> bool {
    words(name).iter().any(|w| KEY_WORDS.contains(&w.as_str()))
}

/// A field path is shown only when every part is plainly a name: letters, `_` and `-`.
fn shown(path: &[&str]) -> Option<String> {
    let plain = |p: &&str| !p.is_empty() && p.len() <= 40 && p.chars().all(|c| c.is_ascii_alphabetic() || c == '_' || c == '-');
    if path.iter().all(plain) { Some(path.join(".")) } else { None }
}

/// The schema's own tables named like secrets: `[token]` and `[upstream.key]`, and `key_cache_seconds`.
fn schema_field(path: &[&str], value: &Value) -> bool {
    match path {
        ["token"] => value.is_table(),
        ["upstream", "key"] => value.is_table(),
        ["upstream", "key_cache_seconds"] => true,
        _ => false,
    }
}

fn scan_key_like<'a>(table: &'a Table, path: &mut Vec<&'a str>) -> Result<(), String> {
    for (name, value) in table {
        path.push(name);
        if key_like(name) && !schema_field(path, value) {
            return Err(match shown(path) {
                Some(p) => format!("the config field {p} looks like a secret: name a command that prints it instead"),
                None => "the config has a field that looks like a secret (name not shown): name a command that prints it instead".into(),
            });
        }
        scan_value(value, path)?;
        path.pop();
    }
    Ok(())
}

fn scan_value<'a>(value: &'a Value, path: &mut Vec<&'a str>) -> Result<(), String> {
    match value {
        Value::Table(t) => scan_key_like(t, path),
        Value::Array(items) => items.iter().try_for_each(|v| scan_value(v, path)),
        _ => Ok(()),
    }
}

/// Refuses any field not in `allowed`.
fn only(table: &Table, at: &[&str], allowed: &[&str]) -> Result<(), String> {
    for name in table.keys() {
        if !allowed.contains(&name.as_str()) {
            let mut path = at.to_vec();
            path.push(name);
            return Err(match shown(&path) {
                Some(p) => format!("the config field {p} is not a setting"),
                None => "the config has a field that is not a setting (name not shown)".into(),
            });
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ values

fn int(t: &Table, field: &str, path: &str, min: i64, max: i64, default: i64) -> Result<i64, String> {
    match t.get(field) {
        None => Ok(default),
        Some(v) => match v.as_integer() {
            Some(n) if (min..=max).contains(&n) => Ok(n),
            _ => Err(format!("{path} must be a whole number from {min} to {max}")),
        },
    }
}

fn secs(t: &Table, field: &str, path: &str) -> Result<Duration, String> {
    Ok(Duration::from_secs(int(t, field, path, 0, 86_400, DEFAULT_CACHE_SECONDS)? as u64))
}

fn string<'a>(t: &'a Table, field: &str, path: &str) -> Result<&'a str, String> {
    t.get(field).ok_or_else(|| format!("{path} is missing"))?.as_str().ok_or_else(|| format!("{path} must be a string"))
}

fn helper(t: &Table, at: &str) -> Result<Helper, String> {
    let argv = t.get("command").ok_or_else(|| format!("{at}.command is missing"))?;
    let argv: Vec<String> = argv
        .as_array()
        .ok_or_else(|| format!("{at}.command must be a list of strings (no shell)"))?
        .iter()
        .map(|v| v.as_str().map(str::to_string))
        .collect::<Option<_>>()
        .ok_or_else(|| format!("{at}.command must be a list of strings (no shell)"))?;
    if !argv.first().is_some_and(|p| p.starts_with('/')) {
        return Err(format!("{at}.command must start with an absolute path"));
    }
    if argv.iter().any(|a| a.contains('\0')) {
        return Err(format!("{at}.command must not hold a NUL byte"));
    }
    let mut env = Vec::new();
    if let Some(e) = t.get("env") {
        let e = e.as_table().ok_or_else(|| format!("{at}.env must be a table of strings"))?;
        for (name, value) in e {
            let ok_name = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if !ok_name {
                return Err(format!("{at}.env has a name that is not an environment variable name"));
            }
            let value = value.as_str().ok_or_else(|| format!("{at}.env must be a table of strings"))?;
            if value.contains('\0') {
                return Err(format!("{at}.env must not hold a NUL byte"));
            }
            env.push((name.clone(), value.to_string()));
        }
    }
    let timeout = int(t, "timeout_seconds", &format!("{at}.timeout_seconds"), 1, 300, DEFAULT_TIMEOUT_SECONDS)?;
    Ok(Helper { argv, env, timeout: Duration::from_secs(timeout as u64) })
}

struct Base {
    scheme: Scheme,
    host: String,
    port: u16,
    authority: String,
    path: String,
    server_name: ServerName<'static>,
}

/// `https://host[:port][/path]`, or `http://` to 127.0.0.0/8 or [::1]. Never echoed.
fn base_url(url: &str) -> Result<Base, String> {
    const MUST: &str = "upstream.base_url must be https://host[:port][/path], or http:// to 127.0.0.1 or [::1]";
    if !url.chars().all(|c| c.is_ascii_graphic()) {
        return Err("upstream.base_url must not hold spaces, control or non-ASCII characters".into());
    }
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        (Scheme::Https, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (Scheme::Http, r)
    } else {
        return Err(MUST.into());
    };
    if rest.contains(['?', '#']) {
        return Err("upstream.base_url must not have a query or a fragment".into());
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err("upstream.base_url must not carry a user or a password".into());
    }
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let (h, after) = r.split_once(']').ok_or(MUST)?;
        (h, after)
    } else {
        match authority.find(':') {
            Some(i) => (&authority[..i], &authority[i..]),
            None => (authority, ""),
        }
    };
    let port = match port {
        "" => {
            if scheme == Scheme::Https {
                443
            } else {
                80
            }
        }
        p => match p.strip_prefix(':').map(str::parse::<u16>) {
            Some(Ok(n)) if n > 0 => n,
            _ => return Err("upstream.base_url has a port that is not 1 to 65535".into()),
        },
    };
    if host.is_empty() {
        return Err(MUST.into());
    }
    let ip: Option<IpAddr> = if authority.starts_with('[') {
        Some(IpAddr::V6(host.parse::<Ipv6Addr>().map_err(|_| MUST)?))
    } else {
        host.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
    };
    let host = host.to_ascii_lowercase();
    if ip.is_none() && (host.len() > 253 || !host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')) {
        return Err(MUST.into());
    }
    if ip.is_some_and(|ip| ip.is_unspecified()) {
        return Err("upstream.base_url must not be an unspecified address".into());
    }
    if scheme == Scheme::Http {
        let loopback = match ip {
            Some(IpAddr::V4(v4)) => v4.is_loopback(),
            Some(IpAddr::V6(v6)) => v6 == Ipv6Addr::LOCALHOST,
            None => false,
        };
        if !loopback {
            return Err("upstream.base_url may use http:// only for 127.0.0.1 (127.0.0.0/8) or [::1]; use https://".into());
        }
    }
    let server_name = ServerName::try_from(host.clone()).map_err(|_| MUST.to_string())?;
    let default_port = if scheme == Scheme::Https { 443 } else { 80 };
    let shown_host = if matches!(ip, Some(IpAddr::V6(_))) { format!("[{host}]") } else { host.clone() };
    let authority = if port == default_port { shown_host } else { format!("{shown_host}:{port}") };
    let path = path.trim_end_matches('/').to_string();
    if format!("{path}/v1/messages/count_tokens").parse::<PathAndQuery>().is_err() {
        return Err("upstream.base_url has a path that is not a valid URL path".into());
    }
    Ok(Base { scheme, host, port, authority, path, server_name })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
[token]
command = ["/hub/bin/secret", "gateway-token"]
env = { HUB = "/hub", AGENT_KEYCHAIN_SERVICE = "ade-hub" }

[[upstream]]
name = "first"
base_url = "https://api.example.com/anthropic/"

[upstream.key]
command = ["/hub/bin/secret", "upstream-api-key"]
"#;

    #[test]
    fn defaults() {
        let c = parse(GOOD).expect("the good config");
        assert_eq!(c.port, 4141);
        assert_eq!(c.max_body, 33_554_432);
        assert_eq!(c.token.helper.timeout, Duration::from_secs(10));
        assert_eq!(c.token.cache, Duration::from_secs(300));
        assert_eq!(c.upstream.key.helper.timeout, Duration::from_secs(10));
        assert_eq!(c.upstream.key.cache, Duration::from_secs(300));
        assert_eq!(c.upstream.auth, AuthHeader::XApiKey);
        assert_eq!(c.upstream.base_path, "/anthropic");
        assert_eq!(c.upstream.authority, "api.example.com");
        assert_eq!(c.upstream.port, 443);
        assert_eq!(c.token.helper.env.len(), 2);
    }

    #[test]
    fn the_example_file_loads() {
        let text = include_str!("../gateway.example.toml");
        let c = parse(text).expect("gateway.example.toml loads");
        assert_eq!(c.port, 4141);
    }

    #[test]
    fn base_urls() {
        let b = base_url("http://[::1]:11434").expect("v6 loopback");
        assert_eq!((b.host.as_str(), b.port, b.authority.as_str()), ("::1", 11434, "[::1]:11434"));
        let b = base_url("https://API.example.com:8443/x//").expect("https");
        assert_eq!((b.host.as_str(), b.authority.as_str(), b.path.as_str()), ("api.example.com", "api.example.com:8443", "/x"));
        let b = base_url("http://127.0.0.1:11434").expect("v4 loopback");
        assert_eq!(b.authority, "127.0.0.1:11434");
        for bad in ["http://localhost:1", "https://a:b:c", "https://[::1", "https://[zz]:1", "https://a_b.example"] {
            assert!(base_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn key_like_names() {
        for name in ["api_key", "apiKey", "x-api-key", "ANTHROPIC_AUTH_TOKEN", "authToken", "token2", "Password", "client.secret"] {
            assert!(key_like(name), "{name}");
        }
        for name in ["AGENT_KEYCHAIN_SERVICE", "HUB", "monkey", "keychain", "auth_header", "tokenizer", "listen_port"] {
            assert!(!key_like(name), "{name}");
        }
        assert_eq!(shown(&["upstream", "key", "secret"]).as_deref(), Some("upstream.key.secret"));
        assert_eq!(shown(&["sk-ant-api03-abc"]), None);
        assert_eq!(shown(&["a b"]), None);
    }
}
