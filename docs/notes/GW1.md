# GW1 design note: what the build changed in "how"

The story's design note allows changes to how, not what. Each change below gives its reason.

## Crates (10 direct; the story allows 12)
`tokio`, `hyper` 1, `hyper-util`, `http-body-util`, `rustls`, `tokio-rustls`, `webpki-roots`, `toml`, `zeroize`, `subtle`.
- **Dropped `serde` and `serde_json`.** GW1 never parses a body. The config is read as a `toml::Table` and checked by
  hand, which also lets the gateway name an unknown field without echoing its value. The error bodies are fixed strings
  with a small JSON escape. GW2 adds `serde_json` when it reads `model`.
- **Added `tokio-rustls`.** It is the rustls adapter for tokio sockets.
- **Added `subtle`.** It gives the constant-time token compare (AC 7), and the tree already had it through rustls.
- **TLS provider is `ring`, not `aws-lc-rs`.** aws-lc-rs builds AWS-LC from C (cmake), which this machine and the
  CI image may not have, and its license (OpenSSL/ISC) would add to the allow-list. rustls 0.23.48 marks
  `crypto::ring::default_provider` deprecated ("no support for post-quantum algorithms"), so it is used under
  `#[allow(deprecated)]` with a comment. **Unsettled:** move to aws-lc-rs (post-quantum key exchange) in a later story.
- **`webpki-roots` is CDLA-Permissive-2.0** (Mozilla's root list, as data). `deny.toml` allows it for that one crate
  as an exception. The allow-list itself stays MIT, Apache-2.0, BSD-3-Clause, ISC, Unicode-3.0.

## Behaviour choices inside the ACs
- **The request body is buffered** (up to `max_body_bytes`) before it is sent. AC 5's "once after an upstream 401"
  means sending the same body again with a fresh key, so the body must be kept. The response is still streamed
  frame by frame (AC 3). The body is never parsed.
- **AC 7 [re-read]: both token headers accepted.** The token may come as `x-api-key`, as `Authorization: Bearer`, or
  both. Every value given must match, and any other `Authorization` scheme is a 401. This is the safe reading either
  way: whichever header Claude Code's `apiKeyHelper` uses, nothing is accepted without the token.
- **A 3xx from the upstream becomes a 502** (`api_error`, no `Location`). The story says a redirect is not followed.
  Passing it on is also unsafe: a client that follows it would send the local token to that place.
- **The header allow-list.** Upstream gets `content-type`, `accept`, `anthropic-version`, `anthropic-beta` and
  `user-agent`, plus `Host` (the upstream's), `content-length` and the key header. Everything else is dropped: the
  SDK's `x-stainless-*`, `accept-encoding` (so the upstream sends plain bytes), cookies and forwarding headers.
  On the way back, hop-by-hop headers, any header named in `Connection`, and `set-cookie` are dropped.
- **One upstream connection per request, no pool.** It is simple, a dropped client closes exactly that connection, and
  the key is never held on an idle connection. GW3 or later can add a pool if latency needs it.
- **Proxy environment variables are ignored** (`HTTP(S)_PROXY`, `ALL_PROXY`). AC 9 says no other host.
- **Helper commands need an absolute path.** No `PATH` lookup, so a planted binary cannot stand in for the helper.
  They inherit the gateway's environment plus the config's `env` table (the hub's helper needs `PATH`), with stdin
  null and stderr discarded.
- **A helper is done when it exits** (review finding F3). Reading stops when the helper process exits, after at most
  250 ms more for what is left in the pipe, so a background process of its own that holds the pipe open cannot hold
  up a request. The helper process itself is killed on a timeout or an error. Its own children are not: a child that
  outlives the helper, or a helper killed at the timeout, is left to finish. A process-group kill would need `libc`
  as a new direct crate (for `killpg`), so it is left for a later story.
- **A helper run is not tied to the client that started it.** It runs in its own task, which holds the lock and stores
  the result. Before, a client that left killed the run, and the next request started it (and a keychain prompt) again.
- **A failed helper run is held for 2 s** (review finding F2). Requests that waited on that run, and any that come
  within 2 s, get the same 502 without running the helper again. A locked keychain then prompts once, not once per
  request. A success clears it.
- **At most 128 connections at once** (review finding F1). A connection past that is closed at once, with no answer.
  When accept fails (no file descriptor left, say), the gateway waits 100 ms before it tries again instead of spinning.
- **The key is checked as it is read:** at most 4096 bytes, printable ASCII, and no inner whitespace after the trim.
  Anything else gives a 502, so a helper printing an error message can never send that message upstream as a header.
- **Key-like config fields are refused by word.** A field is refused if its name has a word from: key, apikey, token,
  secret, password, passwd, passphrase, credential. The words are split on `_ - .`, spaces and camelCase. Only the
  schema's own `[token]`, `[upstream.key]` and `key_cache_seconds` are exempt. A refusal names the field (only when
  the name is plain), never the value.
- **Timeouts:** 30 s to read a request head; 30 s to connect to the upstream with TLS. A response has no time limit,
  since a stream may run long.
- **Exit codes:** 0 for a stop by signal, 1 when it cannot start (port in use), 2 when the arguments or the config
  are refused.

## Known limits (not fixed in GW1)
- Not every copy of the key is zeroized (review finding F4). `Secret` and the Bearer string are. The copies in
  hyper's `HeaderValue`, hyper's write buffer and rustls' buffers are not. The header is marked sensitive, so hyper
  never prints it.
- The TLS success path has no test. The tests use no real vendor, and trusting a test CA would need a code path that
  changes the root store. `upstream_only` shows the refusal of an untrusted certificate (UnknownCA, zero bytes sent).
  The owner's manual Claude Code check covers success against a real upstream.
- An authorised client can send a request body slowly with no timeout. Only a local holder of the token can do this.

## Tooling
- `rust-toolchain.toml` pins `1.99.1`, the version installed here. This machine names that toolchain `stable`, so
  rustup would download a toolchain called `1.99.1`. The local runs use `RUSTUP_TOOLCHAIN=stable` (rustc 1.99.1).
  Avoiding the download takes the owner's yes for one of two: `rustup toolchain link 1.99.1 <stable's path>` (no
  download) or `rustup toolchain install 1.99.1`.
- CI uses no third-party action. Checkout is plain git with the job's read-only token, and the toolchain comes from
  `rust-toolchain.toml`. `cargo-deny` is installed `--locked` at 0.20.2.
