# Contract: the gateway's config file and process interface (GW1)

Established by GW1. GW2 (routes), GW9 (the hub row) and GW10 (install) build on it. A change here needs a story.

## Invocation
- `ade-llm-gateway --config <path>`. No other argument or flag. The listen address cannot be changed.
- Exit codes: `0` stopped by SIGINT or SIGTERM; `1` could not start (port in use, runtime); `2` refused (arguments or
  config). A refusal is one stderr line: `ade-llm-gateway: refused: <why>`. It names the field, never a value.
- Ready line (stderr): `ade-llm-gateway <version>: listening on 127.0.0.1:<port>`. Stop line: `ade-llm-gateway: stopping`.
  Nothing goes to stdout. Requests are never logged.

## Config (TOML, at most 1 MiB; unknown fields refused)
| Field | Type, range | Default |
|---|---|---|
| `listen_port` | integer 1 to 65535 | 4141 |
| `listen_address` | only `"127.0.0.1"` (optional) | 127.0.0.1 |
| `max_body_bytes` | integer 1 to 1 GiB | 33554432 |
| `[token] command` | array of strings; the first is an absolute path | required |
| `[token] env` | table of name to string; names `[A-Za-z_][A-Za-z0-9_]*` | none |
| `[token] timeout_seconds` | 1 to 300 | 10 |
| `[token] cache_seconds` | 0 to 86400 | 300 |
| `[[upstream]]` | exactly one | required |
| `upstream.name` | `[a-z0-9][a-z0-9_-]*`, at most 32 | required |
| `upstream.base_url` | `https://host[:port][/path]`, or `http://` to 127.0.0.1/8 or `[::1]`; no userinfo, query or fragment | required |
| `upstream.auth_header` | `"x-api-key"` or `"bearer"` | required |
| `upstream.key_cache_seconds` | 0 to 86400 | 300 |
| `[upstream.key] command`, `env`, `timeout_seconds` | as for `[token]` | required, none, 10 |

Any other field whose name has a key-like word (key, apikey, token, secret, password, passwd, passphrase,
credential) is refused. Keys never go in the file.

## Helpers (token and key)
- Run with no shell: the given args, the gateway's environment plus `env`, stdin null, stderr discarded.
- Each is run on first use and cached for its cache time. The key is also run once more after an upstream 401.
- A failed run is held for 2 s: requests in that time get the same 502 without running the helper again.
- A run goes on when the client that started it leaves; its result is held for the next requests. Stopping the gateway
  (SIGTERM or Ctrl-C) kills it.
- The helper is done when it exits: output it leaves to a background process of its own is not waited for.
- stdout is trimmed of ASCII whitespace. It must be 1 to 4096 bytes of printable ASCII (0x21 to 0x7e). Anything else,
  a non-zero exit or a timeout gives the client a 502.

## HTTP surface (127.0.0.1:<port> only)
- At most 128 connections at once; a connection past that is closed at once, with no answer.
- `POST /v1/messages` and `POST /v1/messages/count_tokens`; the query is forwarded. Other paths: 404. Other
  methods: 405 with `allow: POST`.
- The local token goes in `x-api-key` or `Authorization: Bearer` (both are accepted; each value given must match).
  Missing or wrong: 401. `Host` must be exactly `127.0.0.1:<port>`, and any `Origin` header is refused: both 403.
- Errors are Anthropic-shaped: `{"type":"error","error":{"type":"<kind>","message":"<fixed text>"}}`, where the kind
  is `authentication_error`, `permission_error`, `not_found_error`, `invalid_request_error`, `request_too_large`
  (413) or `api_error` (502, with `x-should-retry: false` for a helper failure).
