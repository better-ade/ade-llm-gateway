//! Secrets come from helper commands, at use. A secret lives in a zeroized buffer, has no `Display`
//! and a redacting `Debug`, and is never written anywhere by the gateway. The helper's stderr is
//! discarded.

use std::fmt;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

/// The longest secret, after trimming.
pub const MAX_SECRET: usize = 4096;
/// The most a helper may print before it is stopped (trailing whitespace included).
const MAX_OUTPUT: usize = 16 * 1024;

pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// A helper command: an argument list (no shell), extra environment, a time limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Helper {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub timeout: Duration,
}

/// Why a helper gave no secret. Never carries any of its output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelperError {
    Spawn,
    Exit,
    Timeout,
    Empty,
    TooLong,
    BadBytes,
}

/// Runs the helper and returns its stdout, trimmed. Without a shell; stdin and stderr are null.
pub async fn run(helper: &Helper) -> Result<Secret, HelperError> {
    let (program, args) = helper.argv.split_first().ok_or(HelperError::Spawn)?;
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .envs(helper.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|_| HelperError::Spawn)?;
    let mut stdout = child.stdout.take().ok_or(HelperError::Spawn)?;
    let mut buf = Zeroizing::new(vec![0u8; MAX_OUTPUT + 1]);

    let outcome = tokio::time::timeout(helper.timeout, async {
        let mut n = 0;
        loop {
            if n == buf.len() {
                return Err(HelperError::TooLong);
            }
            match stdout.read(&mut buf[n..]).await {
                Ok(0) => break,
                Ok(m) => n += m,
                Err(_) => return Err(HelperError::Spawn),
            }
        }
        let status = child.wait().await.map_err(|_| HelperError::Exit)?;
        Ok((n, status))
    })
    .await;
    drop(stdout);

    let (n, status) = match outcome {
        Ok(Ok(done)) => done,
        Ok(Err(e)) => {
            let _ = child.kill().await;
            return Err(e);
        }
        Err(_) => {
            let _ = child.kill().await;
            return Err(HelperError::Timeout);
        }
    };
    if !status.success() {
        return Err(HelperError::Exit);
    }
    let value = buf[..n].trim_ascii();
    if value.is_empty() {
        return Err(HelperError::Empty);
    }
    if value.len() > MAX_SECRET {
        return Err(HelperError::TooLong);
    }
    if !value.iter().all(|b| (0x21..=0x7e).contains(b)) {
        return Err(HelperError::BadBytes);
    }
    Ok(Secret(Zeroizing::new(value.to_vec())))
}

struct Held {
    value: Option<(Arc<Secret>, Instant)>,
    generation: u64,
}

/// A helper's secret, run on first use and held for `ttl`. One run at a time: requests that arrive
/// while it runs wait for its result.
pub struct Cached {
    helper: Helper,
    ttl: Duration,
    held: Mutex<Held>,
}

impl Cached {
    pub fn new(helper: Helper, ttl: Duration) -> Cached {
        Cached { helper, ttl, held: Mutex::new(Held { value: None, generation: 0 }) }
    }

    /// The held secret and its generation, running the helper if there is none or it is too old.
    pub async fn get(&self) -> Result<(Arc<Secret>, u64), HelperError> {
        let mut held = self.held.lock().await;
        if let Some((s, at)) = &held.value
            && at.elapsed() < self.ttl
        {
            return Ok((Arc::clone(s), held.generation));
        }
        self.refill(&mut held).await
    }

    /// The upstream refused generation `seen`: run the helper again, unless another request already did.
    pub async fn refresh_after_reject(&self, seen: u64) -> Result<(Arc<Secret>, u64), HelperError> {
        let mut held = self.held.lock().await;
        if held.generation != seen
            && let Some((s, _)) = &held.value
        {
            return Ok((Arc::clone(s), held.generation));
        }
        self.refill(&mut held).await
    }

    async fn refill(&self, held: &mut Held) -> Result<(Arc<Secret>, u64), HelperError> {
        held.value = None;
        let s = Arc::new(run(&self.helper).await?);
        held.generation += 1;
        held.value = Some((Arc::clone(&s), Instant::now()));
        Ok((s, held.generation))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let s = Secret(Zeroizing::new(b"sk-sentinel-debug".to_vec()));
        let first = format!("{s:?}");
        let shown = format!("{first} {:?}", Arc::new(s));
        assert!(!shown.contains("sentinel"), "{shown}");
        assert!(shown.contains("<redacted>"));
    }

    #[tokio::test]
    async fn trims_and_checks() {
        let h = |script: &str| Helper {
            argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
            env: vec![("GW_TEST".into(), "v".into())],
            timeout: Duration::from_secs(5),
        };
        assert_eq!(run(&h("printf ' k1 \\n'")).await.expect("k1").expose(), b"k1");
        assert_eq!(run(&h("printf '%s' \"$GW_TEST\"")).await.expect("env").expose(), b"v");
        assert_eq!(run(&h("exit 0")).await.unwrap_err(), HelperError::Empty);
        assert_eq!(run(&h("echo k; exit 2")).await.unwrap_err(), HelperError::Exit);
        assert_eq!(run(&h("printf 'a\\tb'")).await.unwrap_err(), HelperError::BadBytes);
        assert_eq!(run(&h("head -c 4097 /dev/zero | tr '\\0' k")).await.unwrap_err(), HelperError::TooLong);
        assert_eq!(run(&h("head -c 4096 /dev/zero | tr '\\0' k")).await.expect("4096").expose().len(), 4096);
        let slow = Helper { timeout: Duration::from_millis(200), ..h("exec sleep 5") };
        assert_eq!(run(&slow).await.unwrap_err(), HelperError::Timeout);
        let missing = Helper { argv: vec!["/nonexistent/helper".into()], ..h("") };
        assert_eq!(run(&missing).await.unwrap_err(), HelperError::Spawn);
    }
}
