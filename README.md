# ollama-bridge

`ollama-bridge` is a local Ollama and OpenAI-compatible proxy that connects local tools to hosted or private OpenAI-compatible inference providers.

It is designed for ProtoFlow, Kilo Code, OpenCode, shell scripts, and other local tools that expect an Ollama server at `http://127.0.0.1:11434` or an OpenAI-compatible `/v1` API.

The Rust implementation is the primary implementation. It is dependency audited in CI, builds as one self-contained static Linux binary, and performs true asynchronous streaming instead of buffering a complete upstream response before synthesizing stream frames. The hardened Python implementation remains in `src/opencode_proxy` as the v1 reference implementation.

## Features

- Single static Rust binary with no runtime Python dependency
- Ollama endpoints: `/api/tags`, `/api/models`, `/api/version`, `/api/chat`, `/api/generate`
- OpenAI endpoints: `/v1/models`, `/v1/chat/completions`
- True asynchronous upstream streaming
- OpenAI server-sent events passed through incrementally
- Ollama NDJSON generated incrementally from upstream SSE chunks
- Ollama tool calling translated to and from OpenAI-compatible tool calls
- Provider presets for OpenCode Zen, DeepSeek, NVIDIA NIM, OpenRouter, Kilo Code AI Gateway, and OpenAI
- Custom OpenAI-compatible upstreams for local or private inference servers
- Loopback-only listener by default
- Custom upstream SSRF validation, DNS answer pinning, and redirect blocking
- Owner-only state, pid, log, service, and credential files (`0600`, directories `0700`)
- Credential files readable by group or other users are refused
- Request and response size limits
- Bearer token and configured API key redaction in upstream error responses
- systemd user service installation for login startup

## Install

From this repository:

```sh
cargo install --path . --locked
```

This installs two command names, `ollama-bridge` and `opencode-proxy`, with the same interface. Release archives for tagged versions contain the statically linked Linux `ollama-bridge` binary and its SHA-256 checksum.

For Python v1 compatibility testing:

```sh
python3 -m pip install .
python3 -m pytest -q
```

For Rust development:

```sh
cargo test --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Quick start

Pick a provider and set its API key in the environment:

```sh
export DEEPSEEK_API_KEY=...
ollama-bridge run --upstream deepseek
```

Then point ProtoFlow or another local tool at:

```text
http://127.0.0.1:11434
```

The OpenAI-compatible base URL is:

```text
http://127.0.0.1:11434/v1
```

Smoke checks:

```sh
curl http://127.0.0.1:11434/api/tags
curl http://127.0.0.1:11434/v1/models
curl -X POST http://127.0.0.1:11434/api/chat \
  -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"Say hello"}],"stream":false}'
```

Streaming smoke check:

```sh
curl -N -X POST http://127.0.0.1:11434/api/chat \
  -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"Count to five"}],"stream":true}'
```

The NDJSON output should begin before the upstream model has completed its full response when the provider supports streaming.

## Providers

| Provider | Base URL | API key variable | Notes |
| --- | --- | --- | --- |
| `opencode` | `https://opencode.ai/zen/v1` | `OPENCODE_API_KEY` | Includes the verified free-model preset list from the 1.1.1 wheel |
| `deepseek` | `https://api.deepseek.com/v1` | `DEEPSEEK_API_KEY` | `deepseek-chat` and `deepseek-reasoner` |
| `nvidia` | `https://integrate.api.nvidia.com/v1` | `NVIDIA_API_KEY` | Fetches live model IDs when available |
| `openrouter` | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` | Defaults to `openrouter/auto` |
| `kilocode` | `https://ai-gateway.kilo.ai/api/v1` | `KILO_API_KEY` | Kilo AI Gateway OpenAI-compatible endpoint |
| `openai` | `https://api.openai.com/v1` | `OPENAI_API_KEY` | OpenAI API with `gpt-4o-mini` and `gpt-4o` presets |
| `custom` | User supplied | User supplied env var | For Ollama-like, LM Studio-like, vLLM, or private gateways |

OpenCode-compatible auth can also be read from `~/.local/share/opencode/auth.json` when the provider has a matching entry. Environment variables take precedence. The file must be owner-only (`chmod 600`); readable shared credential files are refused.

Custom upstream example:

```sh
export LOCAL_LLM_KEY=optional-token
ollama-bridge run \
  --upstream custom \
  --upstream-url http://127.0.0.1:8000/v1 \
  --api-key-env LOCAL_LLM_KEY \
  --model qwen-local
```

Custom upstream hostnames are resolved during configuration, every resolved address is classified, and the HTTP client is pinned to those validated addresses for the lifetime of the process. This reduces DNS rebinding and validation-to-connect mismatch risk. Redirects are never followed.

## Commands

```text
ollama-bridge run                 run in the foreground
ollama-bridge start               start in the background
ollama-bridge stop                stop the background proxy
ollama-bridge status              show running state, upstream, and auth state
ollama-bridge install-service     install and start a systemd user service
ollama-bridge uninstall-service   remove the systemd user service
```

`opencode-proxy` is installed as a compatibility command name with the same interface.

Useful options for `run`, `start`, and `install-service`:

```text
--upstream opencode|deepseek|nvidia|openrouter|kilocode|openai|custom
--upstream-url URL       custom upstream base URL
--api-key-env VAR        environment variable containing the custom upstream key
--model NAME             default upstream model
--host HOST              listen host, loopback only unless --allow-remote is set
--port N                 listen port, default 11434
--timeout N              upstream timeout in seconds, default 300
--allow-remote           explicitly permit non-loopback binding
--allow-insecure-http    explicitly permit plain HTTP to non-private hosts
```

## ProtoFlow workaround: run at login with systemd user service

ProtoFlow can use the proxy as a local Ollama-compatible service. The verified workaround is to install a systemd user service:

```sh
ollama-bridge install-service
```

Expected output is similar to:

```text
installed and started: opencode-proxy now runs at login via systemd --user
service command: /home/you/.cargo/bin/ollama-bridge run
check anytime with: systemctl --user status opencode-proxy
tip: run 'loginctl enable-linger $USER' if you want it alive even when logged out
```

Manage it with:

```sh
systemctl --user status opencode-proxy
systemctl --user restart opencode-proxy
journalctl --user -u opencode-proxy -f
```

To keep the proxy alive after logout:

```sh
loginctl enable-linger "$USER"
```

To pass provider options into the installed service:

```sh
ollama-bridge install-service --upstream deepseek --model deepseek-chat
```

A systemd user service does not always inherit API keys exported only in your current shell. OpenCode can use `~/.local/share/opencode/auth.json`. For other providers, create a user service override with `systemctl --user edit opencode-proxy`:

```ini
[Service]
Environment=DEEPSEEK_API_KEY=replace-with-your-key
```

Keep any override or environment file private because it contains a secret.

## Security defaults

The proxy is local-first:

- It binds only to loopback unless `--allow-remote` is explicitly supplied.
- Custom upstream URLs must be HTTP or HTTPS, cannot contain credentials, and cannot include parameters, query strings, or fragments.
- Redirects are not followed, so an upstream cannot silently redirect the proxy to an unvalidated host.
- Custom upstream DNS answers are validated and pinned before use.
- Environment proxy settings are not used for upstream requests, because a proxy would receive the final destination resolution outside this bridge's SSRF controls.
- Requests with a non-loopback `Host` header are rejected to reduce DNS rebinding risk.
- Browser cross-site requests are rejected when `Origin` or `Sec-Fetch-Site` identifies them, reducing CSRF risk without changing normal API clients.
- Streaming responses close their connection explicitly so HTTP/1.1 clients can detect completion.
- Link-local, multicast, reserved, and unspecified addresses are rejected. This includes cloud metadata addresses such as `169.254.169.254` and IPv4-mapped IPv6 equivalents.
- Plain HTTP is accepted for loopback and private network upstreams, but not for public hosts unless `--allow-insecure-http` is explicitly supplied.
- State under `~/.local/state/opencode-proxy` is owner-only.
- Credential files readable by group or other users are refused.
- Logs do not include API keys. Upstream error bodies are truncated and Bearer tokens are redacted before being returned to clients.

Even with these controls, do not expose the listener to untrusted networks. If remote access is required, put it behind a properly authenticated reverse proxy or private network boundary.

## Enterprise rollout notes

For managed deployments:

1. Install a signed or checksum-verified release artifact, or build from a locked source revision with `cargo install --path . --locked`.
2. Provide API keys through a secrets manager or environment injection, never in shell history or command line arguments.
3. Keep the default loopback binding unless network policy requires otherwise.
4. Use `systemctl --user` for single-user workstations and a dedicated service account for shared hosts.
5. Run Rust tests, clippy, formatting checks, `cargo audit`, and Python regression tests before release.
6. Treat provider model availability as dynamic; verify the exact model ID against the provider account before rollout.
7. Pin the exact crate version or release checksum in configuration management rather than tracking an unpinned binary download.

## Rust CI and releases

Pull requests run:

- `cargo fmt --all -- --check`
- `cargo clippy --locked --all-targets -- -D warnings`
- `cargo test --locked --all-targets`
- `cargo package --locked --allow-dirty`
- Rust 1.88 minimum-version checking
- `cargo audit` through RustSec's audit action
- the original Python test matrix

Tags matching `v*` build `x86_64-unknown-linux-musl`, verify that the resulting `ollama-bridge` executable is not dynamically linked, and attach the binary plus SHA-256 checksum to the GitHub release.

## Roadmap

- v1: hardened Python proxy, retained as the reference implementation
- v2: Rust/Cargo port with static release binaries, true async streaming, crates.io-ready packaging, and stronger DNS pinning

## License

MIT. See [LICENSE](LICENSE).
