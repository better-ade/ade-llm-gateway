//! AC 10: the lock file is committed, CI builds with --locked and runs cargo deny, at most 12 direct
//! dependencies, the toolchain is pinned.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn table(text: &str, what: &str) -> toml::Table {
    text.parse::<toml::Table>().unwrap_or_else(|_| panic!("{what} is not valid TOML"))
}

fn git(args: &[&str]) -> std::process::Output {
    Command::new("git").args(args).current_dir(root()).output().expect("run git")
}

fn cargo() -> Command {
    Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
}

fn version_of(tool: &Path) -> String {
    let out = Command::new(tool).arg("--version").output().expect("run --version");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.split_whitespace().nth(1).unwrap_or_default().to_string()
}

fn strings(v: Option<&toml::Value>) -> Vec<String> {
    v.and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

#[test]
fn supply_chain_ci() {
    // Cargo.lock is committed (tracked, and not ignored).
    assert!(root().join("Cargo.lock").is_file(), "Cargo.lock is missing");
    assert!(git(&["ls-files", "--error-unmatch", "Cargo.lock"]).status.success(), "Cargo.lock is not tracked by git");
    assert_eq!(git(&["check-ignore", "-q", "Cargo.lock"]).status.code(), Some(1), "Cargo.lock is ignored");

    // CI builds with --locked, runs cargo deny, and uses no third-party action.
    let ci = read(".github/workflows/ci.yml");
    for step in ["cargo test --locked", "cargo deny check", "cargo build --locked --release"] {
        assert!(ci.lines().any(|l| l.trim_start().trim_start_matches("- ").contains(step)), "CI does not run `{step}`");
    }
    assert!(!ci.lines().any(|l| l.trim_start().trim_start_matches("- ").starts_with("uses:")), "CI uses an action");
    assert!(ci.contains("contents: read"), "CI's token is not read-only");

    // cargo deny: crates.io only, no unknown git or registry, no wildcard versions, a license allow-list.
    let deny = table(&read("deny.toml"), "deny.toml");
    let sources = deny.get("sources").and_then(|v| v.as_table()).expect("[sources]");
    assert_eq!(sources.get("unknown-registry").and_then(|v| v.as_str()), Some("deny"));
    assert_eq!(sources.get("unknown-git").and_then(|v| v.as_str()), Some("deny"));
    assert_eq!(strings(sources.get("allow-registry")), ["https://github.com/rust-lang/crates.io-index"]);
    assert!(strings(sources.get("allow-git")).is_empty(), "a git source is allowed");
    let bans = deny.get("bans").and_then(|v| v.as_table()).expect("[bans]");
    assert_eq!(bans.get("wildcards").and_then(|v| v.as_str()), Some("deny"));
    let licenses = deny.get("licenses").and_then(|v| v.as_table()).expect("[licenses]");
    let allowed: BTreeSet<String> = strings(licenses.get("allow")).into_iter().collect();
    let fine: BTreeSet<String> =
        ["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Unicode-3.0"].iter().map(|s| s.to_string()).collect();
    assert!(!allowed.is_empty() && allowed.is_subset(&fine), "license allow-list: {allowed:?}");
    // Exactly one license exception: Mozilla's root list in webpki-roots, as data. No other crate gets one.
    let exceptions = licenses.get("exceptions").and_then(|v| v.as_array()).expect("[licenses] exceptions");
    assert_eq!(exceptions.len(), 1, "license exceptions: {exceptions:?}");
    let exception = exceptions[0].as_table().expect("an exception is a table");
    assert_eq!(exception.get("crate").and_then(|v| v.as_str()), Some("webpki-roots"), "{exception:?}");
    assert_eq!(strings(exception.get("allow")), ["CDLA-Permissive-2.0"], "{exception:?}");
    assert_eq!(exception.len(), 2, "the exception has only `crate` and `allow`: {exception:?}");
    // OpenSSL, native-tls and reqwest are banned outright (no wrapper may bring them in).
    let banned = bans.get("deny").and_then(|v| v.as_array()).expect("[bans] deny");
    let mut denied = BTreeSet::new();
    for entry in banned {
        match entry {
            toml::Value::String(name) => {
                denied.insert(name.clone());
            }
            toml::Value::Table(t) => {
                assert!(!t.contains_key("wrappers"), "a ban with wrappers: {t:?}");
                denied.insert(t.get("crate").or_else(|| t.get("name")).and_then(|v| v.as_str()).expect("a ban names its crate").to_string());
            }
            other => panic!("a [bans] deny entry is not a crate: {other:?}"),
        }
    }
    for name in ["openssl", "openssl-sys", "native-tls", "reqwest"] {
        assert!(denied.contains(name), "{name} is not banned: {denied:?}");
    }
    let advisories = deny.get("advisories").and_then(|v| v.as_table()).expect("[advisories]");
    assert_eq!(advisories.get("yanked").and_then(|v| v.as_str()), Some("deny"));

    // At most 12 direct dependencies, counted from Cargo.toml and checked against cargo metadata.
    let manifest = table(&read("Cargo.toml"), "Cargo.toml");
    let mut direct = BTreeSet::new();
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(t) = manifest.get(section).and_then(|v| v.as_table()) {
            direct.extend(t.keys().cloned());
        }
    }
    if let Some(targets) = manifest.get("target").and_then(|v| v.as_table()) {
        for t in targets.values().filter_map(|v| v.as_table()) {
            for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(d) = t.get(section).and_then(|v| v.as_table()) {
                    direct.extend(d.keys().cloned());
                }
            }
        }
    }
    let meta = cargo()
        .args(["metadata", "--format-version", "1", "--no-deps", "--offline", "--locked"])
        .current_dir(root())
        .output()
        .expect("run cargo metadata");
    assert!(meta.status.success(), "cargo metadata failed: {}", String::from_utf8_lossy(&meta.stderr));
    let from_metadata = String::from_utf8_lossy(&meta.stdout).matches("\"req\":").count();
    assert_eq!(from_metadata, direct.len(), "cargo metadata and Cargo.toml disagree on the direct dependencies");
    assert!(direct.len() <= 12, "{} direct dependencies: {direct:?}", direct.len());

    // The toolchain is pinned to an exact version, and it is the one in use.
    let pin = table(&read("rust-toolchain.toml"), "rust-toolchain.toml");
    let channel = pin
        .get("toolchain")
        .and_then(|v| v.get("channel"))
        .and_then(|v| v.as_str())
        .expect("[toolchain] channel")
        .to_string();
    let parts: Vec<&str> = channel.split('.').collect();
    assert!(
        parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())),
        "the channel is not an exact version: {channel}"
    );
    let cargo_path = PathBuf::from(std::env::var_os("CARGO").expect("CARGO is set by cargo test"));
    assert_eq!(version_of(&cargo_path), channel, "cargo in use");
    assert_eq!(version_of(&cargo_path.with_file_name("rustc")), channel, "rustc in use");
    let msrv = manifest.get("package").and_then(|p| p.get("rust-version")).and_then(|v| v.as_str()).expect("rust-version");
    assert!(channel.starts_with(&format!("{msrv}.")) || channel == msrv, "rust-version {msrv} is not the pinned {channel}");
}
