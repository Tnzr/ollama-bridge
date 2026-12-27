# ollama-bridge

`ollama-bridge` publishes `opencode-proxy`, a zero-dependency Python proxy that exposes local Ollama and OpenAI-compatible endpoints and forwards requests to hosted or local OpenAI-compatible providers.

It is designed for ProtoFlow, Kilo Code, OpenCode, shell scripts, and other local tools that expect an Ollama server at `http://127.0.0.1:11434` or an OpenAI-compatible `/v1` API.

## Features

- Python 3.8+ standard library only, no runtime dependencies
- Ollama endpoints: `/api/tags`, `/api/models`, `/api/version`, `/api/chat`, `/api/generate`
- OpenAI endpoints: `/v1/models`, `/v1/chat/completions`
- Provider presets for OpenCode Zen, DeepSeek, NVIDIA NIM, OpenRouter, and Kilo Code AI Gateway
- Custom OpenAI-compatible upstreams for local or private inference servers
- Loopback-only listener by default
- Custom upstream SSRF validation and redirect blocking
- Owner-only state, pid, log, and service files (`0600`, directories `0700`)
- Request and response size limits
- Bearer token redaction in upstream error responses
- systemd user service installation for login startup

## Install

From this repository:

```sh
python3 -m pip install .
```

For development:

```sh
python3 -m pip install -e '.[dev]'
python3 -m pytest -q
```

## Quick start

Pick a provider and set its API key in the environment:

```sh
export DEEPSEEK_API_KEY=...
opencode-proxy run --upstream deepseek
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

## Providers

| Provider | Base URL | API key variable | Notes |
| --- | --- | --- | --- |
| `opencode` | `https://opencode.ai/zen/v1` | `OPENCODE_API_KEY` | Includes the verified free-model preset list from the 1.1.1 wheel |
| `deepseek` | `https://api.deepseek.com/v1` | `DEEPSEEK_API_KEY` | `deepseek-chat` and `deepseek-reasoner` |
| `nvidia` | `https://integrate.api.nvidia.com/v1` | `NVIDIA_API_KEY` | Fetches live model IDs when available |
| `openrouter` | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` | Defaults to `openrouter/auto` |
| `kilocode` | `https://ai-gateway.kilo.ai/api/v1` | `KILO_API_KEY` | Kilo AI Gateway OpenAI-compatible endpoint |
| `custom` | User supplied | User supplied env var | For Ollama-like, LM Studio-like, vLLM, or private gateways |

OpenCode-compatible auth can also be read from `~/.local/share/opencode/auth.json` when the provider has a matching entry. Environment variables take precedence.

Custom upstream example:

```sh
export LOCAL_LLM_KEY=optional-token
opencode-proxy run \
  --upstream custom \
  --upstream-url http://127.0.0.1:8000/v1 \
  --api-key-env LOCAL_LLM_KEY \
  --model qwen-local
```

## Commands

```text
opencode-proxy run                 run in the foreground
opencode-proxy start               start in the background
opencode-proxy stop                stop the background proxy
opencode-proxy status              show running state, upstream, and auth state
opencode-proxy install-service     install and start a systemd user service
opencode-proxy uninstall-service   remove the systemd user service
```

`ollama-bridge` is installed as a second command name with the same interface.

Useful options for `run`, `start`, and `install-service`:

```text
--upstream opencode|deepseek|nvidia|openrouter|kilocode|custom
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
opencode-proxy install-service
```

Expected output is similar to:

```text
Created symlink ~/.config/systemd/user/default.target.wants/opencode-proxy.service -> ~/.config/systemd/user/opencode-proxy.service.
installed and started: opencode-proxy now runs at login via systemd --user
service command: ~/.local/bin/opencode-proxy run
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
opencode-proxy install-service --upstream deepseek --model deepseek-chat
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
- Custom upstream URLs must be HTTP or HTTPS, cannot contain credentials, and cannot include query strings or fragments.
- Redirects are not followed, so an upstream cannot silently redirect the proxy to an unvalidated host.
- Environment proxy settings are not used for upstream requests, because a proxy would receive the final destination resolution outside this bridge's SSRF controls.
- Requests with a non-loopback `Host` header are rejected to reduce DNS rebinding risk.
- Browser cross-site requests are rejected when `Origin` or `Sec-Fetch-Site` identifies them, reducing CSRF risk without changing normal API clients.
- Streaming responses close their connection explicitly so HTTP/1.1 clients can detect completion.
- Link-local, multicast, reserved, and unspecified addresses are rejected. This includes cloud metadata addresses such as `169.254.169.254`.
- Plain HTTP is accepted for loopback and private network upstreams, but not for public hosts unless `--allow-insecure-http` is explicitly supplied.
- State under `~/.local/state/opencode-proxy` is owner-only.
- Logs do not include API keys. Upstream error bodies are truncated and Bearer tokens are redacted before being returned to clients.

Even with these controls, do not expose the listener to untrusted networks. If remote access is required, put it behind a properly authenticated reverse proxy or private network boundary.

## Enterprise rollout notes

For managed deployments:

1. Install with a locked Python version and verify the package hash or source artifact.
2. Provide API keys through a secrets manager or environment injection, never in shell history or command line arguments.
3. Keep the default loopback binding unless network policy requires otherwise.
4. Use `systemctl --user` for single-user workstations and a dedicated service account for shared hosts.
5. Run CI tests and dependency audit before release. Runtime dependencies are intentionally empty.
6. Treat provider model availability as dynamic; verify the exact model ID against the provider account before rollout.

## Roadmap

- v1: hardened Python proxy, this release line
- v2: evaluate a Rust/Cargo port for smaller binaries, stronger packaging, and easier static distribution

## License

MIT. See [LICENSE](LICENSE).
