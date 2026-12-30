//! ade-llm-gateway: listens on 127.0.0.1 only and forwards the Anthropic Messages API to one
//! Anthropic-compatible upstream, taking the upstream key from a helper command at use.
//!
//! Usage: `ade-llm-gateway --config <path>`. Exit codes: 0 stopped by a signal, 1 could not start,
//! 2 refused (arguments or config). One line per process event, on stderr; never a request.

mod config;
mod errors;
mod proxy;
mod secret;
mod server;

use std::path::PathBuf;
use std::process::ExitCode;

fn refused(why: &str) -> ExitCode {
    eprintln!("ade-llm-gateway: refused: {why}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let path = match args.as_slice() {
        [flag, path] if flag == "--config" => PathBuf::from(path),
        _ => return refused("usage: ade-llm-gateway --config <path> (no other argument; the address is always 127.0.0.1)"),
    };
    let cfg = match config::load(&path) {
        Ok(c) => c,
        Err(why) => return refused(&why),
    };
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(_) => {
            eprintln!("ade-llm-gateway: cannot start the runtime");
            return ExitCode::from(1);
        }
    };
    rt.block_on(server::run(cfg))
}
