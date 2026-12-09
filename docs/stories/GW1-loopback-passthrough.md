# GW1: A loopback passthrough to one Anthropic-compatible upstream

Status: **Approved 2026-12-09.** Owner's picks: `1A 2A 3A 4A 5A 6B 7A 8A 9A 10A 11B`, note "create the repo".
Risk: **high** (it reads a key and sends the hub's prompts to a vendor). After: none (new repo).
Copied from the epic (ade-brain `docs/stories/GW-ade-llm-gateway-epic.md`, section 3); the repo was created on the
owner's yes. How the build differs from the design note below: `docs/notes/GW1.md`.

Specialist: backend (Rust). Verification command for this repo: `cargo test --locked && cargo deny check` (the owner
approves it with the repo; the hub's own command stays `bash tests/run.sh`). Creating `better-ade/ade-llm-gateway` needs
the owner's yes.

**Goal.** A single static binary listens on 127.0.0.1 and forwards the Messages API to one Anthropic-compatible upstream,
streaming included, taking the upstream key from a helper command at use. It forwards bytes; it does not yet read or
change the body.

**Acceptance criteria** (each is a test name, all in `tests/`, run against a fake upstream in the test process):
1. `loopback_only` (tests/bind.rs): the listen address is always `127.0.0.1:<port>`. A config with `0.0.0.0`, `::`,
   `::1`, a LAN address, a hostname or `localhost` makes the binary exit 2 with one line, and nothing listens. No flag and
   no environment variable changes the address.
2. `passthrough_json` (tests/proxy.rs): `POST /v1/messages` with `stream` absent reaches the upstream at
   `<base_url>/v1/messages` with a byte-identical body; the client gets the upstream's status and body byte for byte.
3. `passthrough_stream` (tests/proxy.rs): with `"stream": true` the SSE events reach the client in order, and the first
   event arrives before the upstream finishes (no buffering). If the client disconnects, the upstream request is dropped.
4. `headers_forwarded` (tests/proxy.rs): `anthropic-version`, `anthropic-beta` and `content-type` reach the upstream
   unchanged. The client's `Authorization` and `x-api-key` never do; the upstream gets the key from the helper in the
   header the config names (`x-api-key` or `Authorization: Bearer`). Hop-by-hop headers are dropped.
5. `key_from_command` (tests/secrets.rs): the key comes from `key_command` (an argument list, run without a shell, 10 s
   limit, stdout trimmed, at most 4 KiB). It runs on first use, is held in memory, runs again after the cache time
   (default 300 s) and once after an upstream 401. Ten requests run it once. A command that fails, times out or prints
   nothing gives an Anthropic-shaped 502 and sends nothing upstream.
6. `no_secret_in_output` (tests/secrets.rs): with a sentinel key and a sentinel prompt, neither string appears in the
   binary's stdout, stderr or any file it wrote, including on an error path and with `RUST_LOG=trace`. A config that has a
   key-like field (`api_key`, `key`, `token`, `secret`, `password`) is refused at load, naming the field, not the value.
   The helper's stderr is discarded, never logged.
7. `local_token` (tests/auth.rs): every request needs the local token, got from `token_command` the same way as the key
   (Claude Code's `apiKeyHelper` sends it as `x-api-key` and as Bearer **[re-read]**). Missing or wrong: 401 and nothing is
   forwarded. A `Host` header that is not `127.0.0.1:<port>` and any `Origin` header: 403. The compare is constant-time.
8. `paths_and_limits` (tests/proxy.rs): `POST /v1/messages/count_tokens` passes through like `/v1/messages`. Any other path
   is 404 and any other method 405, both in the Anthropic error shape. A body over the limit (default 32 MiB) is 413.
9. `upstream_only` (tests/net.rs): the only outbound connection in a run is to the configured upstream (and the two
   helper commands run as processes). The upstream must be `https`, or `http` only on loopback (for Ollama and tests). TLS
   is verified against the bundled roots. A redirect is not followed. No other host is contacted, so there is no telemetry.
10. `supply_chain_ci` (tests/ci.rs and the CI job): `Cargo.lock` is committed and CI builds with `--locked`; `cargo deny
    check` (advisories, licenses, bans, sources: crates.io only) passes; the count of direct dependencies is at most 12;
    the toolchain version is pinned in `rust-toolchain.toml`.

**Design note (the builder may change how, not what).**
- Language: Rust (decision D1). `tokio`, `hyper` 1 with `hyper-util` and `http-body-util`, `rustls` with `webpki-roots`
  (no OpenSSL), `serde`, `serde_json`, `toml`. No `reqwest`, no web framework: fewer crates to audit. The builder may swap
  a crate and says why.
- Forwarding is byte-for-byte: the body is streamed, not parsed. GW2 will read only the `model` field; GW4 onward
  parse fully.
- Config (TOML), a sketch. Keys never appear in it; commands are argument lists, not shell strings, so there is no
  quoting hazard. The hub's helper needs two environment values (`HUB`, `AGENT_KEYCHAIN_SERVICE`), so a command may carry
  an `env` table of non-secret strings:

  ```toml
  listen_port = 4141                      # the address is always 127.0.0.1
  max_body_bytes = 33554432

  [token]                                 # what Claude Code must present
  command = ["/hub/bin/secret", "gateway-token"]
  env = { HUB = "/hub", AGENT_KEYCHAIN_SERVICE = "ade-hub" }

  [[upstream]]
  name = "first"
  base_url = "https://api.deepseek.com/anthropic"
  auth_header = "x-api-key"               # or "bearer"
  key_cache_seconds = 300
  [upstream.key]
  command = ["/hub/bin/secret", "deepseek-api-key"]
  env = { HUB = "/hub", AGENT_KEYCHAIN_SERVICE = "ade-hub" }
  ```
- Errors use the Anthropic shape: `{"type":"error","error":{"type":"...","message":"..."}}`, so Claude Code shows a real
  message. Messages never include a key, a header value or a body.
- Logging: one line per process event (start, bind, refusal). No request line in GW1; GW3 adds the usage log.
- The key is in a `Zeroizing`-style buffer and is never `Debug`-printed (a wrapper type with a redacting `Debug`).
- Dropped on purpose in GW1: any body inspection, retries, a second upstream, a usage log, `/v1/models`.

**Proposed files (sketch, new repo `better-ade/ade-llm-gateway`).**
```
Cargo.toml              # [package] ade-llm-gateway; the dependency list above; [profile.release] lto, strip, panic=abort
Cargo.lock              # committed
rust-toolchain.toml     # pinned stable
deny.toml               # advisories deny, licenses allow-list (MIT, Apache-2.0, BSD, ISC, Unicode), sources crates.io only
gateway.example.toml    # the config above, no key
src/main.rs             # parse args (--config path only), load, bind, serve; exit codes 0 / 2 refused
src/config.rs           # TOML into types; refuse key-like fields; refuse non-loopback or non-https upstream
src/secret.rs           # run_command(argv, env) -> Redacted<String>; cache with TTL; one retry after 401
src/server.rs           # accept loop on 127.0.0.1; Host/Origin/token checks; route table (two POST paths)
src/proxy.rs            # stream request body up, stream response body down; header allow-list
src/errors.rs           # Anthropic-shaped error bodies
tests/common/mod.rs     # fake upstream (hyper), fake helper script, free port
tests/{bind,proxy,secrets,auth,net,ci}.rs
.github/workflows/ci.yml  # cargo test --locked; cargo deny check; cargo build --locked --release
README.md  SECURITY.md  LICENSE (owner picks, decision D5)
```

**Test plan.**
- Unit tests for config refusals and the redacting wrapper; integration tests start the real binary on a free port against
  an in-process fake upstream, so no vendor and no key is ever involved.
- `loopback_only`: loop over the refused addresses, assert exit 2 and a connect to each fails.
- `passthrough_stream`: the fake upstream sends event 1, waits on a channel, then event 2; the test reads event 1 before
  releasing the channel (proves no buffering). Drop the client; assert the fake sees its connection closed.
- `key_from_command`: the helper is a script that appends to a counter file; assert the count after 10 requests, after the
  cache time (a short TTL in the test) and after a forced 401. Failure modes: non-zero exit, sleep 11 s (limit set short
  in the test), empty output.
- `no_secret_in_output`: sentinel strings through every path including errors; scan captured output and the temp dir.
- `local_token`, `paths_and_limits`: table-driven, one row per refused case.
- `upstream_only`: the fake upstream is the only listener; a second decoy listener must see no connection. The TLS
  checks use a self-signed fake and assert it is refused.
- `supply_chain_ci`: `cargo metadata` counts direct dependencies; the CI job is the proof for `deny` and `--locked`.
- A manual check (owner, not a test): a real Claude Code session against the fake, recorded in the PR.

**Not in GW1.** Multi-upstream routing (GW2), any translation (GW4), the hub row (GW9), install (GW10).

**Open questions.** None that block the build; the decisions in section 4 shape later stories.
