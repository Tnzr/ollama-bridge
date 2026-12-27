# Security policy

## Supported versions

Security fixes are applied to the latest release line on `main`.

| Version | Supported |
| --- | --- |
| 2.x Rust | Yes |
| 1.2.x Python | Best effort |
| Older | No |

## Reporting a vulnerability

Do not open a public issue for a vulnerability. Report privately through GitHub Security Advisories for this repository, or contact the maintainer through the GitHub profile associated with `Tnzr`.

Include:

- affected version or commit
- reproduction steps
- expected and actual behavior
- whether API keys, local services, or remote network access are involved
- suggested mitigation, if known

Please do not include live API keys or customer data in a report.

## Threat model

This proxy bridges local client applications to remote or private OpenAI-compatible inference providers. Important assets are provider API keys, prompt contents, model responses, local network services, and the workstation account running the proxy.

Primary threats considered:

- accidental exposure of the proxy listener beyond loopback
- malicious or mistaken custom upstream URLs used for SSRF
- redirect-based SSRF after initial URL validation
- leakage of bearer tokens through logs or error responses
- local users reading pid, log, state, or service files
- oversized requests or responses exhausting memory

## Built-in controls

- Loopback-only binding by default, with non-loopback binding requiring `--allow-remote`
- Non-loopback `Host` headers rejected to reduce DNS rebinding risk
- Browser cross-site requests rejected when browser security headers identify them
- Streaming responses use explicit connection close so clients receive correct end-of-response framing
- Custom upstream validation for scheme, credentials, hostname resolution, IP classification, path parameters, query strings, and fragments
- Custom upstream DNS answers pinned after validation to reduce validation-to-connect mismatch risk
- Link-local, multicast, reserved, and unspecified destination addresses rejected, including IPv4-mapped IPv6 forms
- HTTP redirects disabled
- Environment HTTP(S) proxy settings bypassed so upstream resolution and destination validation stay under the bridge's control
- Plain HTTP rejected for public destinations unless explicitly enabled
- Request body limit of 1 MiB
- Upstream response limit of 20 MiB
- Upstream error passthrough limit of 4 KiB
- Bearer token redaction in upstream error bodies
- State directory mode `0700` and state files mode `0600`
- OpenCode credential files readable by group or other users are refused by the Rust implementation
- systemd user unit uses `NoNewPrivileges=true` and `PrivateTmp=true`

## Operational guidance

- Keep the listener on `127.0.0.1` unless there is a documented need.
- Never pass API keys as command line arguments.
- Prefer environment injection from a secret manager.
- Protect shell history and CI logs from accidental key exposure.
- Review provider-specific data retention and routing policies before sending confidential prompts.
- Use a dedicated service account on shared machines.
- If remote access is required, terminate authentication and authorization in a reverse proxy or gateway rather than relying on this development proxy.
- Rotate provider keys immediately if a log, transcript, issue, or bug report may have exposed them.

## Out of scope

The proxy does not currently provide client authentication, authorization, rate limiting, prompt filtering, audit trails, or multi-tenant isolation. It is a local bridge, not a production API gateway.

## Disclosure policy

Confirmed vulnerabilities are fixed on `main` and released as a patch version when practical. Reporters are credited unless they request otherwise.
