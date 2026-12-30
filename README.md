# ade-llm-gateway

ADE's own LLM gateway. It is a single binary that listens on `127.0.0.1` only and forwards the Anthropic Messages
API to one Anthropic-compatible upstream, streaming included. The upstream key comes from a helper command at use.
Keys never go in the config.

Status: **GW1**, a byte-for-byte passthrough. It does not read or change the body. Routing, usage logs and other
API formats come in later stories.

## Run

```sh
cargo build --locked --release
cp gateway.example.toml gateway.toml            # change the commands and the base_url
target/release/ade-llm-gateway --config gateway.toml
```

Point Claude Code at it with `ANTHROPIC_BASE_URL=http://127.0.0.1:4141`. Use an `apiKeyHelper` that prints the local
token (the same value `[token] command` prints). Check Claude Code's current settings docs before relying on this.

What it accepts, refuses and prints: `.ade/context/gateway-config.md`.

## Guarantees (each is a test in `tests/`)
- It listens on 127.0.0.1 only. No config, flag or environment variable changes that (`loopback_only`).
- Every request needs the local token. A wrong `Host` or any `Origin` is refused (`local_token`).
- The key and the prompt never reach stdout, stderr or a file, even with `RUST_LOG=trace` (`no_secret_in_output`).
- The only outbound connection is to the configured upstream: https against the bundled roots, or http to loopback.
  It follows no redirects, sends no telemetry and ignores proxy variables (`upstream_only`).

## Verify

```sh
cargo test --locked && cargo deny check
```

## License
MIT, see `LICENSE`.
