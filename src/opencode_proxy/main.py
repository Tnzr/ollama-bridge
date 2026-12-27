#!/usr/bin/env python3
"""Local Ollama/OpenAI-compatible proxy for OpenAI-compatible LLM providers.

Zero runtime dependencies: Python 3.8+ standard library only.
"""

import argparse
import copy
import errno
import http.client
import ipaddress
import json
import os
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.2.0"
MAX_REQUEST_BYTES = 1024 * 1024
MAX_RESPONSE_BYTES = 20 * 1024 * 1024
MAX_ERROR_BYTES = 4 * 1024
REQUEST_TIMEOUT_SECONDS = 30
MAX_WORKERS = 64
TOKEN_RE = re.compile(rb"(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)

UPSTREAMS = {
    "opencode": {
        "base": "https://opencode.ai/zen/v1",
        "key_env": "OPENCODE_API_KEY",
        "auth_keys": ("opencode", "opencode-zen", "zen"),
        "models": [
            "deepseek-v4.1-flash-free",
            "mimo-v2.6-flash-free",
            "big-pickle",
            "iceman-free",
            "jev-1.13-free",
            "nemotron-3.5-super-vl-free",
            "nemotron-3.5-lightning-free",
            "muse-ember-1.1-free",
            "flint-v1.1-free",
            "hy4-flash-free",
            "minimax-m2.5-free",
        ],
        "default_model": "deepseek-v4.1-flash-free",
    },
    "deepseek": {
        "base": "https://api.deepseek.com/v1",
        "key_env": "DEEPSEEK_API_KEY",
        "auth_keys": ("deepseek",),
        "models": ["deepseek-chat", "deepseek-reasoner"],
        "default_model": "deepseek-chat",
    },
    "nvidia": {
        "base": "https://integrate.api.nvidia.com/v1",
        "key_env": "NVIDIA_API_KEY",
        "auth_keys": ("nvidia",),
        "models": [],
        "default_model": "nvidia/llama-3.1-nemotron-70b-instruct",
    },
    "openrouter": {
        "base": "https://openrouter.ai/api/v1",
        "key_env": "OPENROUTER_API_KEY",
        "auth_keys": ("openrouter",),
        "models": [],
        "default_model": "openrouter/auto",
    },
    "kilocode": {
        "base": "https://ai-gateway.kilo.ai/api/v1",
        "key_env": "KILO_API_KEY",
        "auth_keys": ("kilocode", "kilo"),
        "models": [],
        "default_model": "anthropic/claude-sonnet-4.5",
    },
}

STATE_DIR = os.path.expanduser("~/.local/state/opencode-proxy")
PIDFILE = os.path.join(STATE_DIR, "opencode-proxy.pid")
LOGFILE = os.path.join(STATE_DIR, "opencode-proxy.log")
SERVICE_PATH = os.path.expanduser("~/.config/systemd/user/opencode-proxy.service")
AUTH_PATH = os.path.expanduser("~/.local/share/opencode/auth.json")


class Config:
    upstream = "opencode"
    base = UPSTREAMS["opencode"]["base"]
    key_env = UPSTREAMS["opencode"]["key_env"]
    api_key = None
    models = list(UPSTREAMS["opencode"]["models"])
    default_model = UPSTREAMS["opencode"]["default_model"]
    timeout = 300
    allow_insecure_http = False
    allow_remote = False


CFG = Config()


class ConfigError(ValueError):
    pass


def _warn(message):
    print(f"[proxy] warning: {message}", file=sys.stderr)


def _redact_bytes(body, secret=None):
    body = TOKEN_RE.sub(rb"\1[redacted]", body)
    if secret:
        body = body.replace(secret.encode(), b"[redacted]")
    return body


def secure_mkdir(path, mode=0o700):
    os.makedirs(path, exist_ok=True)
    os.chmod(path, mode)


def secure_write(path, content, mode=0o600):
    secure_mkdir(os.path.dirname(path), 0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
    finally:
        os.chmod(path, mode)


def secure_append_file(path):
    secure_mkdir(os.path.dirname(path), 0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.chmod(path, 0o600)
    return os.fdopen(fd, "a")


def _mode_is_private(path):
    try:
        return not (stat.S_IMODE(os.stat(path).st_mode) & 0o077)
    except OSError:
        return True


def load_api_key(env_var, auth_keys):
    key = os.environ.get(env_var)
    if key:
        return key.strip() or None
    try:
        if not _mode_is_private(AUTH_PATH):
            _warn(f"{AUTH_PATH} is readable by other users; run chmod 600 {AUTH_PATH}")
        with open(AUTH_PATH) as f:
            data = json.load(f)
        for entry_key in auth_keys:
            entry = data.get(entry_key)
            if isinstance(entry, dict):
                value = entry.get("key") or entry.get("access")
                if isinstance(value, str) and value.strip():
                    return value.strip()
    except FileNotFoundError:
        pass
    except Exception as e:
        _warn(f"could not parse {AUTH_PATH}: {e}")
    return None


def _addresses_for_host(hostname):
    try:
        ip = ipaddress.ip_address(hostname.strip("[]"))
        return [ip]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise ConfigError(f"upstream host {hostname!r} does not resolve: {e}")
    addrs = []
    for info in infos:
        try:
            addrs.append(ipaddress.ip_address(info[4][0]))
        except ValueError:
            continue
    if not addrs:
        raise ConfigError(f"upstream host {hostname!r} has no usable IP addresses")
    return addrs


def validate_destination_addresses(hostname):
    addrs = _addresses_for_host(hostname)
    dangerous = [
        str(addr)
        for addr in addrs
        if addr.is_unspecified or addr.is_multicast or addr.is_link_local or addr.is_reserved
    ]
    if dangerous:
        raise ConfigError(
            "upstream host resolves to a link-local, multicast, reserved, or unspecified address: "
            + ", ".join(sorted(set(dangerous)))
        )
    return addrs


def validate_upstream_url(url, allow_insecure_http=False):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ConfigError("upstream URL must use http or https")
    if parsed.username or parsed.password:
        raise ConfigError("upstream URL must not contain credentials")
    if not parsed.hostname:
        raise ConfigError("upstream URL must include a hostname")
    if parsed.params or parsed.query or parsed.fragment:
        raise ConfigError("upstream URL must not contain parameters, query, or fragment")
    try:
        parsed.port
    except ValueError as e:
        raise ConfigError(f"upstream URL has an invalid port: {e}")

    addrs = validate_destination_addresses(parsed.hostname)
    non_public = [str(addr) for addr in addrs if not addr.is_global]
    only_non_public = bool(non_public) and len(non_public) == len(addrs)
    if parsed.scheme == "http" and not allow_insecure_http and not only_non_public:
        raise ConfigError("plain HTTP is only allowed for loopback/private upstreams or with --allow-insecure-http")
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", "", ""))


def is_loopback_host(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host in ("localhost", "localhost.localdomain") or host.endswith(".localhost")


def validate_listen_host(host, allow_remote=False):
    if allow_remote:
        return
    if not is_loopback_host(host):
        raise ConfigError(
            f"refusing to listen on non-loopback host {host!r}; pass --allow-remote only on a trusted network"
        )


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _connect_to_validated_address(connection, require_non_public=False):
    addrs = []
    seen = set()
    resolved = validate_destination_addresses(connection.host)
    if require_non_public and any(addr.is_global for addr in resolved):
        raise ConfigError("plain HTTP upstream DNS now resolves to a public address")
    for addr in resolved:
        key = str(addr)
        if key not in seen:
            seen.add(key)
            addrs.append(addr)
    last_error = None
    for addr in addrs:
        try:
            connection.sock = connection._create_connection(
                (str(addr), connection.port), connection.timeout, connection.source_address
            )
            break
        except OSError as e:
            last_error = e
    else:
        if last_error is not None:
            raise last_error
        raise ConfigError(f"upstream host {connection.host!r} has no usable IP addresses")
    try:
        connection.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError as e:
        if e.errno != errno.ENOPROTOOPT:
            raise
    if connection._tunnel_host:
        connection._tunnel()


class ValidatedHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        _connect_to_validated_address(self, require_non_public=not CFG.allow_insecure_http)


class ValidatedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        _connect_to_validated_address(self)
        server_hostname = self._tunnel_host or self.host
        self.sock = self._context.wrap_socket(self.sock, server_hostname=server_hostname)


class ValidatedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(ValidatedHTTPConnection, req)


class ValidatedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(ValidatedHTTPSConnection, req)


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirectHandler(), ValidatedHTTPHandler(), ValidatedHTTPSHandler())


def read_limited(stream, limit):
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"response exceeds {limit} bytes")
    return data


def upstream_request(path, payload, method="POST"):
    body = json.dumps(payload, separators=(",", ":")).encode() if payload is not None else None
    headers = {"Content-Type": "application/json", "User-Agent": f"opencode-proxy/{VERSION}"}
    if CFG.api_key:
        headers["Authorization"] = f"Bearer {CFG.api_key}"
    req = urllib.request.Request(CFG.base + path, data=body, headers=headers, method=method)
    try:
        resp = OPENER.open(req, timeout=CFG.timeout)
        try:
            return 200, read_limited(resp, MAX_RESPONSE_BYTES)
        finally:
            resp.close()
    except urllib.error.HTTPError as e:
        try:
            body = read_limited(e, MAX_ERROR_BYTES)
        except Exception:
            body = b'{"error":"upstream returned an unreadable error"}'
        return e.code, _redact_bytes(body, CFG.api_key)
    except Exception as e:
        return 502, json.dumps({"error": f"upstream request failed: {e.__class__.__name__}"}).encode()


def list_models():
    if not CFG.models:
        status, body = upstream_request("/models", None, method="GET")
        if status == 200:
            try:
                data = json.loads(body)
                ids = sorted(m["id"] for m in data.get("data", []) if m.get("id"))
                if ids:
                    return ids
            except Exception:
                pass
    return list(CFG.models or [CFG.default_model])


def ollama_tags():
    return {
        "models": [
            {
                "name": m,
                "model": m,
                "modified_at": "2026-01-01T00:00:00Z",
                "size": 0,
                "digest": CFG.upstream,
                "details": {"family": CFG.upstream, "parameter_size": "", "quantization_level": ""},
            }
            for m in list_models()
        ]
    }


def openai_models():
    return {
        "object": "list",
        "data": [{"id": m, "object": "model", "created": 0, "owned_by": CFG.upstream} for m in list_models()],
    }


def ollama_messages_to_openai(messages):
    converted = []
    tool_ids = {}
    synthetic_id = 0
    for raw_message in messages if isinstance(messages, list) else []:
        if not isinstance(raw_message, dict):
            continue
        message = copy.deepcopy(raw_message)
        calls = message.get("tool_calls")
        if isinstance(calls, list):
            for call in calls:
                if not isinstance(call, dict):
                    continue
                function = call.get("function")
                if not isinstance(function, dict):
                    continue
                if not call.get("type"):
                    call["type"] = "function"
                if not call.get("id"):
                    call["id"] = f"call_ollama_{synthetic_id}"
                    synthetic_id += 1
                arguments = function.get("arguments")
                if not isinstance(arguments, str):
                    function["arguments"] = json.dumps(arguments if arguments is not None else {}, separators=(",", ":"))
                name = function.get("name")
                if name:
                    tool_ids.setdefault(name, []).append(call["id"])
        if message.get("role") == "tool" and not message.get("tool_call_id"):
            tool_name = message.get("tool_name") or message.get("name")
            ids = tool_ids.get(tool_name) or []
            message["tool_call_id"] = ids.pop(0) if ids else "call_ollama_tool_result"
        message.pop("tool_name", None)
        converted.append(message)
    return converted


def openai_tool_calls_to_ollama(tool_calls):
    if not isinstance(tool_calls, list):
        raise ValueError("upstream returned malformed tool calls")
    converted = copy.deepcopy(tool_calls)
    for call in converted:
        if not isinstance(call, dict):
            continue
        function = call.get("function")
        if not isinstance(function, dict):
            continue
        arguments = function.get("arguments")
        if isinstance(arguments, str):
            try:
                parsed = json.loads(arguments)
            except json.JSONDecodeError:
                raise ValueError("upstream returned malformed tool arguments")
            if not isinstance(parsed, dict):
                raise ValueError("upstream returned non-object tool arguments")
            function["arguments"] = parsed
    return converted


def ollama_chat_to_openai(payload):
    out = {
        "model": payload.get("model") or CFG.default_model,
        "messages": ollama_messages_to_openai(payload.get("messages", [])),
        "stream": bool(payload.get("stream", True)),
    }
    for key in ("tools", "tool_choice"):
        if key in payload:
            out[key] = payload[key]
    opts = payload.get("options") or {}
    if "temperature" in opts:
        out["temperature"] = opts["temperature"]
    if "num_predict" in opts:
        out["max_tokens"] = opts["num_predict"]
    return out


def openai_resp_to_ollama(data, model):
    content = ""
    tool_calls = None
    try:
        upstream_message = data["choices"][0]["message"]
    except Exception:
        upstream_message = {}
    if isinstance(upstream_message, dict):
        content = upstream_message.get("content") or ""
        if upstream_message.get("tool_calls"):
            tool_calls = openai_tool_calls_to_ollama(upstream_message["tool_calls"])
    usage = data.get("usage") or {}
    message = {"role": "assistant", "content": content}
    if tool_calls:
        message["tool_calls"] = tool_calls
    return {
        "model": model,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "message": message,
        "done": True,
        "done_reason": "stop",
        "total_duration": 0,
        "eval_count": usage.get("completion_tokens", 0),
        "prompt_eval_count": usage.get("prompt_tokens", 0),
    }


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    def __init__(self, server_address, handler_class, max_workers=MAX_WORKERS):
        self._worker_slots = threading.BoundedSemaphore(max_workers)
        super().__init__(server_address, handler_class)

    def process_request(self, request, client_address):
        self._worker_slots.acquire()
        try:
            super().process_request(request, client_address)
        except Exception:
            self._worker_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._worker_slots.release()


class Handler(BaseHTTPRequestHandler):
    server_version = f"opencode-proxy/{VERSION}"
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.connection.settimeout(REQUEST_TIMEOUT_SECONDS)

    def log_message(self, fmt, *args):
        clean_args = tuple(str(a).split("?")[0] if isinstance(a, str) else a for a in args)
        sys.stderr.write("[proxy] " + fmt % clean_args + "\n")

    def _send_json(self, obj, status=200):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ValueError("invalid Content-Length")
        if length < 0:
            raise ValueError("invalid Content-Length")
        if length > MAX_REQUEST_BYTES:
            raise ValueError("request too large")
        raw = self.rfile.read(length) if length else b"{}"
        return json.loads(raw)

    def _read_json_or_error(self):
        try:
            payload = self._read_body()
            if not isinstance(payload, dict):
                raise ValueError("JSON body must be an object")
            return payload
        except (ValueError, json.JSONDecodeError) as e:
            self._send_json({"error": str(e)}, 400)
            return None

    def _passthrough_error(self, status, body):
        body = _redact_bytes(body[:MAX_ERROR_BYTES], CFG.api_key)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _host_without_port(self, value):
        value = value.strip()
        if value.startswith("["):
            return value.split("]", 1)[0].strip("[]")
        return value.rsplit(":", 1)[0] if ":" in value else value

    def _trusted_local_request(self):
        host = self.headers.get("Host")
        if host and not CFG.allow_remote and not is_loopback_host(self._host_without_port(host)):
            return False
        origin = self.headers.get("Origin")
        if origin:
            origin_host = urllib.parse.urlparse(origin).hostname
            if not origin_host or not is_loopback_host(origin_host):
                return False
        if (self.headers.get("Sec-Fetch-Site") or "").lower() == "cross-site":
            return False
        return True

    def _reject_if_untrusted(self):
        if self._trusted_local_request():
            return False
        self._send_json({"error": "untrusted local request rejected"}, 403)
        return True

    def do_GET(self):
        if self._reject_if_untrusted():
            return
        path = urllib.parse.urlsplit(self.path).path
        if path in ("/api/tags", "/api/models"):
            return self._send_json(ollama_tags())
        if path == "/api/version":
            return self._send_json({"version": VERSION})
        if path == "/v1/models":
            return self._send_json(openai_models())
        if path in ("/", "/api", "/api/"):
            return self._send_json({"status": "ok", "upstream": CFG.upstream, "base": CFG.base, "authenticated": bool(CFG.api_key)})
        self._send_json({"error": "not found"}, 404)

    def do_POST(self):
        if self._reject_if_untrusted():
            return
        path = urllib.parse.urlsplit(self.path).path
        if path in ("/v1/chat/completions", "/chat/completions"):
            payload = self._read_json_or_error()
            if payload is None:
                return
            self._handle_openai_chat(payload)
            return
        if path in ("/api/chat", "/api/generate"):
            payload = self._read_json_or_error()
            if payload is None:
                return
            self._handle_ollama_chat(path, payload)
            return
        self._send_json({"error": "not found"}, 404)

    def _handle_openai_chat(self, payload):
        if not payload.get("model"):
            payload["model"] = CFG.default_model
        want_stream = bool(payload.get("stream"))
        payload["stream"] = False
        for key in ("stream_options", "keep_alive", "options"):
            payload.pop(key, None)
        status, body = upstream_request("/chat/completions", payload)
        if status != 200:
            return self._passthrough_error(status, body)
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            return self._send_json({"error": "upstream returned invalid JSON"}, 502)
        if not want_stream:
            return self._send_json(data)
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            return self._send_json({"error": "upstream returned malformed JSON"}, 502)
        choice = choices[0]
        chunk = {
            "id": data.get("id", "chatcmpl-proxy"),
            "object": "chat.completion.chunk",
            "created": data.get("created", int(time.time())),
            "model": data.get("model", payload["model"]),
            "choices": [{
                "index": 0,
                "delta": choice.get("message", {"role": "assistant", "content": ""}),
                "finish_reason": choice.get("finish_reason", "stop"),
            }],
        }
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        self.wfile.write(f"data: {json.dumps(chunk, separators=(',', ':'))}\n\n".encode())
        self.wfile.write(b"data: [DONE]\n\n")

    def _handle_ollama_chat(self, path, payload):
        if path == "/api/generate":
            messages = ([{"role": "system", "content": payload["system"]}] if payload.get("system") else [])
            messages.append({"role": "user", "content": payload.get("prompt", "")})
            payload = {
                "model": payload.get("model"),
                "messages": messages,
                "stream": payload.get("stream", True),
                "options": payload.get("options"),
            }
        oai = ollama_chat_to_openai(payload)
        model = oai["model"]
        want_stream = bool(payload.get("stream", True))
        oai["stream"] = False
        status, body = upstream_request("/chat/completions", oai)
        if status != 200:
            return self._passthrough_error(status, body)
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            return self._send_json({"error": "upstream returned invalid JSON"}, 502)
        try:
            final = openai_resp_to_ollama(data, model)
        except ValueError as e:
            return self._send_json({"error": str(e)}, 502)
        if path == "/api/generate":
            content = final.pop("message")["content"]
            final["response"] = content
        if not want_stream:
            return self._send_json(final)
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if path == "/api/generate":
            chunk = {"model": model, "created_at": now, "response": final["response"], "done": False}
            final["response"] = ""
        else:
            chunk = {"model": model, "created_at": now, "message": dict(final["message"]), "done": False}
            final_message = dict(final["message"])
            final_message["content"] = ""
            final_message.pop("tool_calls", None)
            final["message"] = final_message
        self.wfile.write((json.dumps(chunk, separators=(",", ":")) + "\n").encode())
        self.wfile.write((json.dumps(final, separators=(",", ":")) + "\n").encode())


def configure(args):
    CFG.upstream = args.upstream
    CFG.timeout = args.timeout
    CFG.allow_insecure_http = args.allow_insecure_http
    if args.upstream == "custom":
        if not args.upstream_url:
            raise ConfigError("--upstream custom requires --upstream-url")
        CFG.base = validate_upstream_url(args.upstream_url.rstrip("/"), args.allow_insecure_http)
        CFG.key_env = args.api_key_env
        CFG.api_key = os.environ.get(args.api_key_env, "").strip() if args.api_key_env else None
        CFG.models = [args.model] if args.model else []
        CFG.default_model = args.model or "default"
    else:
        spec = UPSTREAMS[args.upstream]
        CFG.base = spec["base"]
        CFG.key_env = spec["key_env"]
        CFG.api_key = load_api_key(spec["key_env"], spec["auth_keys"])
        CFG.models = list(spec["models"])
        CFG.default_model = args.model or spec["default_model"]


def build_parser():
    parser = argparse.ArgumentParser(
        prog="opencode-proxy",
        description="Ollama/OpenAI-compatible proxy to OpenCode Zen, DeepSeek, NVIDIA NIM, OpenRouter, Kilo Code, or custom backends",
    )
    parser.add_argument("--port", type=int, default=11434, help="listen port (default 11434, the Ollama port)")
    parser.add_argument("--host", default="127.0.0.1", help="listen host (default loopback only)")
    parser.add_argument("--allow-remote", action="store_true", help="allow binding outside loopback (trusted networks only)")
    parser.add_argument("--upstream", default="deepseek", choices=sorted(list(UPSTREAMS) + ["custom"]))
    parser.add_argument("--upstream-url", default=None, help="base URL for --upstream custom")
    parser.add_argument("--api-key-env", default=None, help="env var holding the API key for --upstream custom")
    parser.add_argument("--model", default=None, help="default upstream model")
    parser.add_argument("--timeout", type=int, default=300, help="upstream timeout in seconds")
    parser.add_argument("--allow-insecure-http", action="store_true", help="permit plain HTTP to non-private upstream hosts")
    return parser


def serve(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        validate_listen_host(args.host, args.allow_remote)
        CFG.allow_remote = args.allow_remote
        configure(args)
    except ConfigError as e:
        print(f"[proxy] error: {e}", file=sys.stderr)
        return 2

    if not CFG.api_key and CFG.upstream != "custom":
        print(f"[proxy] WARNING: no credentials found for upstream '{CFG.upstream}'.", file=sys.stderr)
        print(f"[proxy] Set {CFG.key_env} or store a key in ~/.local/share/opencode/auth.json.", file=sys.stderr)

    server = BoundedThreadingHTTPServer((args.host, args.port), Handler)
    print(f"[proxy] listening on http://{args.host}:{args.port} -> {CFG.base} (upstream: {CFG.upstream}, model: {CFG.default_model})")
    print(f"[proxy] auth: {'key loaded' if CFG.api_key else 'NO KEY'}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _pid_running(pid):
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except (OSError, ProcessLookupError):
        return False
    cmdline_path = f"/proc/{pid}/cmdline"
    try:
        with open(cmdline_path, "rb") as f:
            cmdline = f.read().replace(b"\x00", b" ")
        return b"opencode_proxy.main" in cmdline or b"opencode-proxy" in cmdline
    except OSError:
        return False


def _read_pid():
    try:
        with open(PIDFILE) as f:
            return int(f.read().strip())
    except Exception:
        return None


def _check_listen_available(host, port):
    probe = None
    try:
        probe = socket.create_server((host, port))
    except OSError as e:
        print(f"[proxy] error: cannot listen on {host}:{port}: {e}", file=sys.stderr)
        return False
    finally:
        if probe is not None:
            probe.close()
    return True


def cmd_start(argv):
    pid = _read_pid()
    if pid and _pid_running(pid):
        print(f"opencode-proxy already running (pid {pid})")
        return 0
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        validate_listen_host(args.host, args.allow_remote)
        configure(args)
    except ConfigError as e:
        print(f"[proxy] error: {e}", file=sys.stderr)
        return 2
    if not _check_listen_available(args.host, args.port):
        return 1
    log = secure_append_file(LOGFILE)
    proc = subprocess.Popen(
        [sys.executable, "-m", "opencode_proxy.main", "run"] + argv,
        stdout=log,
        stderr=log,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
        cwd="/",
    )
    time.sleep(0.2)
    if proc.poll() is not None:
        try:
            os.remove(PIDFILE)
        except OSError:
            pass
        print(f"opencode-proxy exited during startup; check log: {LOGFILE}", file=sys.stderr)
        return 1
    secure_write(PIDFILE, str(proc.pid))
    print(f"opencode-proxy started (pid {proc.pid}), log: {LOGFILE}")
    print("listening on http://127.0.0.1:11434 - point ProtoFlow there")
    return 0


def cmd_stop():
    pid = _read_pid()
    if not pid or not _pid_running(pid):
        print("opencode-proxy is not running")
        return 0
    os.kill(pid, signal.SIGTERM)
    try:
        os.remove(PIDFILE)
    except OSError:
        pass
    print(f"opencode-proxy stopped (pid {pid})")
    return 0


def cmd_status():
    pid = _read_pid()
    if pid and _pid_running(pid):
        print(f"opencode-proxy running (pid {pid})")
        print("endpoint: http://127.0.0.1:11434")
        try:
            with urllib.request.urlopen("http://127.0.0.1:11434/", timeout=3) as r:
                info = json.loads(r.read())
            print(f"upstream: {info.get('upstream')} ({info.get('base')})")
            print(f"auth: {'key loaded' if info.get('authenticated') else 'NO KEY'}")
        except Exception:
            print("(could not query the running server)")
        return 0
    print("opencode-proxy is not running")
    return 1


def cmd_install_service(argv):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        validate_listen_host(args.host, args.allow_remote)
        configure(args)
    except ConfigError as e:
        print(f"[proxy] error: {e}", file=sys.stderr)
        return 2
    if not CFG.api_key and CFG.upstream != "custom":
        print(f"[proxy] warning: no credentials found for upstream '{CFG.upstream}' in this shell", file=sys.stderr)
        print("[proxy] configure the key for the systemd user manager or provider auth file before relying on the service", file=sys.stderr)
    exe = shutil.which("opencode-proxy")
    if not exe:
        exe = os.path.join(os.path.dirname(sys.executable), "opencode-proxy")
    service_argv = [exe, "run"] + list(argv)
    exec_start = shlex.join(service_argv).replace("%", "%%").replace("$", "$$")
    secure_mkdir(os.path.dirname(SERVICE_PATH), 0o700)
    unit = f"""[Unit]
Description=LLM local proxy (Ollama-compatible bridge for ProtoFlow)

[Service]
ExecStart={exec_start}
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=default.target
"""
    secure_write(SERVICE_PATH, unit)
    subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
    result = subprocess.run(["systemctl", "--user", "enable", "--now", "opencode-proxy"], check=False)
    if result.returncode == 0:
        print("installed and started: opencode-proxy now runs at login via systemd --user")
        print(f"service command: {exec_start}")
        print("check anytime with: systemctl --user status opencode-proxy")
        print("tip: run 'loginctl enable-linger $USER' if you want it alive even when logged out")
    else:
        print(f"service file written to {SERVICE_PATH} but systemctl --user failed; run 'opencode-proxy start' instead")
    return result.returncode


def cmd_uninstall_service():
    subprocess.run(["systemctl", "--user", "disable", "--now", "opencode-proxy"], check=False)
    try:
        os.remove(SERVICE_PATH)
    except OSError:
        pass
    subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
    print("systemd user service removed")
    return 0


def usage():
    print(__doc__ or "")
    print("usage: opencode-proxy <command> [options]")
    print()
    print("commands:")
    print("  run                 run in the foreground")
    print("  start               start in the background")
    print("  stop                stop the background proxy")
    print("  status              running state, active upstream and auth")
    print("  install-service     autostart at login via systemd --user")
    print("  uninstall-service   remove the systemd user service")
    print()
    print("options (for run/start/install-service):")
    print("  --upstream opencode|deepseek|nvidia|openrouter|kilocode|custom")
    print("  --upstream-url URL     base URL for custom upstreams")
    print("  --api-key-env VAR      env var with the key for custom upstreams")
    print("  --model NAME           default model")
    print("  --port N               listen port (default 11434)")
    print("  --allow-remote         bind outside loopback (use carefully)")
    print("  --allow-insecure-http  permit plain HTTP to non-private hosts")


def cli():
    if len(sys.argv) < 2:
        usage()
        sys.exit(0)
    cmd, rest = sys.argv[1], sys.argv[2:]
    if cmd in ("-h", "--help", "help"):
        usage()
        sys.exit(0)
    if cmd in ("-V", "--version", "version"):
        print(VERSION)
        sys.exit(0)
    if cmd == "run":
        sys.exit(serve(rest) or 0)
    if cmd == "start":
        sys.exit(cmd_start(rest))
    if cmd == "stop":
        sys.exit(cmd_stop())
    if cmd == "status":
        sys.exit(cmd_status())
    if cmd == "install-service":
        sys.exit(cmd_install_service(rest))
    if cmd == "uninstall-service":
        sys.exit(cmd_uninstall_service())
    print(f"unknown command: {cmd}", file=sys.stderr)
    sys.exit(2)


if __name__ == "__main__":
    cli()
