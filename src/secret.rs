//! Secrets come from helper commands, at use. A secret lives in a zeroized buffer, has no `Display`
//! and a redacting `Debug`, and is never written anywhere by the gateway. The helper's stderr is
//! discarded.

use std::fmt;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex, OwnedMutexGuard};
use zeroize::Zeroizing;

/// The longest secret, after trimming.
pub const MAX_SECRET: usize = 4096;
/// The most a helper may print before it is stopped (trailing whitespace included).
const MAX_OUTPUT: usize = 16 * 1024;
/// After the helper exits, how long to wait for what is left in its pipe. A background process of
/// its own may hold the pipe open; the gateway does not wait for that.
const DRAIN: Duration = Duration::from_millis(250);
/// How long a failed run is held: requests in that time get its error without running the helper.
const FAILURE_HOLD: Duration = Duration::from_secs(2);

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
/// The helper is done when it exits (or closes stdout and exits); on a timeout or an error it is
/// killed. Its own children are not.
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
    let mut n = 0;

    let outcome = tokio::time::timeout(helper.timeout, async {
        // Read until the output ends or the helper exits, whichever comes first.
        let status = loop {
            if n == buf.len() {
                return Err(HelperError::TooLong);
            }
            tokio::select! {
                read = stdout.read(&mut buf[n..]) => match read {
                    Ok(0) => break child.wait().await.map_err(|_| HelperError::Exit)?,
                    Ok(m) => n += m,
                    Err(_) => return Err(HelperError::Spawn),
                },
                status = child.wait() => break status.map_err(|_| HelperError::Exit)?,
            }
        };
        // It has exited, so all it wrote is in the pipe: take that, without waiting on a process of
        // its own that still holds the pipe open.
        let _ = tokio::time::timeout(DRAIN, async {
            while n < buf.len() {
                match stdout.read(&mut buf[n..]).await {
                    Ok(0) | Err(_) => break,
                    Ok(m) => n += m,
                }
            }
        })
        .await;
        if n == buf.len() {
            return Err(HelperError::TooLong);
        }
        Ok(status)
    })
    .await;
    drop(stdout);

    let status = match outcome {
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
    failed: Option<(HelperError, Instant)>,
    generation: u64,
}

impl Held {
    /// The last run's error, while it is held.
    fn recent_failure(&self) -> Option<HelperError> {
        self.failed.filter(|(_, at)| at.elapsed() < FAILURE_HOLD).map(|(e, _)| e)
    }
}

/// A helper's secret, run on first use and held for `ttl`. One run at a time: requests that arrive
/// while it runs wait for its result. A failure is held for `FAILURE_HOLD`, so those requests, and any
/// in that time, get the same error without running the helper again (a locked keychain prompts once).
/// A run is not tied to the request that started it: if that client leaves, the run goes on and its
/// result is held for the others. It ends with the helper, at its time limit, or with the gateway.
pub struct Cached {
    helper: Helper,
    ttl: Duration,
    held: Arc<Mutex<Held>>,
}

impl Cached {
    pub fn new(helper: Helper, ttl: Duration) -> Cached {
        Cached { helper, ttl, held: Arc::new(Mutex::new(Held { value: None, failed: None, generation: 0 })) }
    }

    /// The held secret and its generation, running the helper if there is none or it is too old.
    pub async fn get(&self) -> Result<(Arc<Secret>, u64), HelperError> {
        let held = Arc::clone(&self.held).lock_owned().await;
        if let Some((s, at)) = &held.value
            && at.elapsed() < self.ttl
        {
            return Ok((Arc::clone(s), held.generation));
        }
        if let Some(e) = held.recent_failure() {
            return Err(e);
        }
        self.refill(held).await
    }

    /// The upstream refused generation `seen`: run the helper again, unless another request already
    /// did since. Then that run's result is shared: its secret, or its error while the error is held.
    pub async fn refresh_after_reject(&self, seen: u64) -> Result<(Arc<Secret>, u64), HelperError> {
        let held = Arc::clone(&self.held).lock_owned().await;
        if held.generation != seen
            && let Some((s, _)) = &held.value
        {
            return Ok((Arc::clone(s), held.generation));
        }
        if let Some(e) = held.recent_failure() {
            return Err(e);
        }
        self.refill(held).await
    }

    /// Runs the helper in a task of its own, which keeps the lock until the result is stored: dropping
    /// this future (the client left) does not stop the run.
    async fn refill(&self, mut held: OwnedMutexGuard<Held>) -> Result<(Arc<Secret>, u64), HelperError> {
        let helper = self.helper.clone();
        let task = tokio::spawn(async move {
            held.value = None;
            let s = match run(&helper).await {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    held.failed = Some((e, Instant::now()));
                    return Err(e);
                }
            };
            held.failed = None;
            held.generation += 1;
            held.value = Some((Arc::clone(&s), Instant::now()));
            Ok((s, held.generation))
        });
        // The task is never aborted; it fails to join only when the gateway is stopping.
        task.await.unwrap_or(Err(HelperError::Spawn))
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
