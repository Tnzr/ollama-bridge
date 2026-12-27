import json
import os
import stat
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from opencode_proxy import main


class UrlValidationTests(unittest.TestCase):
    def test_allows_https_public_ip(self):
        self.assertEqual(main.validate_upstream_url("https://1.1.1.1/v1"), "https://1.1.1.1/v1")

    def test_rejects_plain_http_public_ip(self):
        with self.assertRaises(main.ConfigError):
            main.validate_upstream_url("http://1.1.1.1/v1")

    def test_allows_plain_http_loopback(self):
        self.assertEqual(main.validate_upstream_url("http://127.0.0.1:8000/v1"), "http://127.0.0.1:8000/v1")

    def test_rejects_cloud_metadata_link_local(self):
        with self.assertRaises(main.ConfigError):
            main.validate_upstream_url("http://169.254.169.254/latest/meta-data")

    def test_rejects_credentials_and_non_http_schemes(self):
        with self.assertRaises(main.ConfigError):
            main.validate_upstream_url("https://user:pass@1.1.1.1/v1")
        with self.assertRaises(main.ConfigError):
            main.validate_upstream_url("file:///tmp/passwd")

    def test_loopback_binding_rules(self):
        main.validate_listen_host("127.0.0.1")
        main.validate_listen_host("localhost")
        with self.assertRaises(main.ConfigError):
            main.validate_listen_host("0.0.0.0")
        main.validate_listen_host("0.0.0.0", allow_remote=True)


class TransformTests(unittest.TestCase):
    def test_ollama_chat_conversion(self):
        old_model = main.CFG.default_model
        main.CFG.default_model = "fallback"
        try:
            out = main.ollama_chat_to_openai({
                "messages": [{"role": "user", "content": "hi"}],
                "options": {"temperature": 0.2, "num_predict": 32},
            })
        finally:
            main.CFG.default_model = old_model
        self.assertEqual(out["model"], "fallback")
        self.assertEqual(out["temperature"], 0.2)
        self.assertEqual(out["max_tokens"], 32)

    def test_openai_response_conversion(self):
        out = main.openai_resp_to_ollama({
            "choices": [{"message": {"content": "hello"}}],
            "usage": {"completion_tokens": 2, "prompt_tokens": 3},
        }, "model-x")
        self.assertEqual(out["message"]["content"], "hello")
        self.assertEqual(out["eval_count"], 2)
        self.assertEqual(out["prompt_eval_count"], 3)
        self.assertTrue(out["done"])

    def test_authorization_tokens_are_redacted(self):
        body = b'{"error":"Authorization: Bearer abcdef1234567890 failed"}'
        self.assertNotIn(b"abcdef1234567890", main._redact_bytes(body))

    def test_raw_configured_credential_is_redacted(self):
        body = b'{"error":"key raw-secret-value failed"}'
        redacted = main._redact_bytes(body, "raw-secret-value")
        self.assertNotIn(b"raw-secret-value", redacted)


class FilePermissionTests(unittest.TestCase):
    def test_secure_write_uses_owner_only_permissions(self):
        directory = "/tmp/opencode-proxy-test-dir"
        path = os.path.join(directory, "secret-file")
        try:
            main.secure_write(path, "x")
            mode = stat.S_IMODE(os.stat(path).st_mode)
            dir_mode = stat.S_IMODE(os.stat(directory).st_mode)
            self.assertEqual(mode, 0o600)
            self.assertEqual(dir_mode, 0o700)
        finally:
            try:
                os.remove(path)
                os.rmdir(directory)
            except OSError:
                pass


class FakeUpstream(BaseHTTPRequestHandler):
    last_payload = None

    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(length))
        self.assert_upstream_payload = payload
        FakeUpstream.last_payload = payload
        message = {"role": "assistant", "content": "proxied"}
        if payload.get("tools"):
            message["tool_calls"] = [{"id": "call-1", "type": "function", "function": {"name": "lookup", "arguments": "{}"}}]
        body = json.dumps({
            "id": "chatcmpl-test",
            "created": 1,
            "model": payload.get("model"),
            "choices": [{"message": message, "finish_reason": "stop"}],
            "usage": {"completion_tokens": 1, "prompt_tokens": 1},
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ProxyIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = ThreadingHTTPServer(("127.0.0.1", 0), FakeUpstream)
        cls.upstream_thread = threading.Thread(target=cls.upstream.serve_forever, daemon=True)
        cls.upstream_thread.start()

        cls.old = (main.CFG.upstream, main.CFG.base, main.CFG.api_key, main.CFG.models, main.CFG.default_model)
        main.CFG.upstream = "custom"
        main.CFG.base = f"http://127.0.0.1:{cls.upstream.server_port}/v1"
        main.CFG.api_key = None
        main.CFG.models = ["test-model"]
        main.CFG.default_model = "test-model"
        cls.proxy = ThreadingHTTPServer(("127.0.0.1", 0), main.Handler)
        cls.proxy_thread = threading.Thread(target=cls.proxy.serve_forever, daemon=True)
        cls.proxy_thread.start()
        cls.url = f"http://127.0.0.1:{cls.proxy.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.proxy.shutdown()
        cls.proxy.server_close()
        cls.upstream.shutdown()
        cls.upstream.server_close()
        (main.CFG.upstream, main.CFG.base, main.CFG.api_key, main.CFG.models, main.CFG.default_model) = cls.old

    def post_json(self, path, payload):
        body = json.dumps(payload).encode()
        req = urllib.request.Request(self.url + path, data=body, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as response:
            return response.status, response.read()

    def test_openai_non_streaming_chat(self):
        status, body = self.post_json("/v1/chat/completions", {"messages": [{"role": "user", "content": "hi"}]})
        data = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(data["choices"][0]["message"]["content"], "proxied")
        self.assertEqual(data["model"], "test-model")

    def test_ollama_non_streaming_chat(self):
        status, body = self.post_json("/api/chat", {"messages": [{"role": "user", "content": "hi"}], "stream": False})
        data = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(data["message"]["content"], "proxied")
        self.assertTrue(data["done"])

    def test_models_endpoint(self):
        with urllib.request.urlopen(self.url + "/v1/models", timeout=5) as response:
            data = json.loads(response.read())
        self.assertEqual(data["data"][0]["id"], "test-model")


    def test_ollama_stream_final_record_does_not_repeat_content(self):
        status, body = self.post_json("/api/chat", {"messages": [{"role": "user", "content": "hi"}], "stream": True})
        lines = [json.loads(line) for line in body.decode().splitlines()]
        self.assertEqual(status, 200)
        self.assertEqual(lines[0]["message"]["content"], "proxied")
        self.assertEqual(lines[-1]["message"]["content"], "")
        self.assertTrue(lines[-1]["done"])

    def test_ollama_tools_are_forwarded_and_returned(self):
        tools = [{"type": "function", "function": {"name": "lookup", "parameters": {"type": "object"}}}]
        status, body = self.post_json("/api/chat", {"messages": [], "tools": tools, "stream": False})
        data = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(FakeUpstream.last_payload["tools"], tools)
        self.assertEqual(data["message"]["tool_calls"][0]["function"]["name"], "lookup")
        self.assertEqual(data["message"]["tool_calls"][0]["function"]["arguments"], {})

    def test_ollama_tool_followup_gain_openai_ids_and_string_arguments(self):
        payload = {
            "messages": [
                {"role": "assistant", "tool_calls": [{"type": "function", "function": {"name": "lookup", "arguments": {"city": "Paris"}}}]},
                {"role": "tool", "tool_name": "lookup", "content": "18C"},
            ]
        }
        out = main.ollama_chat_to_openai(payload)
        call = out["messages"][0]["tool_calls"][0]
        self.assertEqual(call["function"]["arguments"], '{"city":"Paris"}')
        self.assertTrue(call["id"])
        self.assertEqual(call["type"], "function")
        self.assertEqual(out["messages"][1]["tool_call_id"], call["id"])
        self.assertNotIn("tool_name", out["messages"][1])

    def test_malformed_tool_arguments_are_rejected(self):
        calls = [{"type": "function", "function": {"name": "lookup", "arguments": "not-json"}}]
        with self.assertRaises(ValueError):
            main.openai_tool_calls_to_ollama(calls)
        calls[0]["function"]["arguments"] = '["not-an-object"]'
        with self.assertRaises(ValueError):
            main.openai_tool_calls_to_ollama(calls)
        with self.assertRaises(ValueError):
            main.openai_tool_calls_to_ollama(1)

    def test_streamed_tool_call_is_not_repeated_in_final_record(self):
        tools = [{"type": "function", "function": {"name": "lookup", "parameters": {"type": "object"}}}]
        status, body = self.post_json("/api/chat", {"messages": [], "tools": tools, "stream": True})
        lines = [json.loads(line) for line in body.decode().splitlines()]
        self.assertEqual(status, 200)
        self.assertIn("tool_calls", lines[0]["message"])
        self.assertNotIn("tool_calls", lines[-1]["message"])

    def test_explicit_remote_mode_allows_remote_host_header(self):
        old = main.CFG.allow_remote
        main.CFG.allow_remote = True
        try:
            req = urllib.request.Request(self.url + "/v1/models", headers={"Host": "workspace.example"})
            with urllib.request.urlopen(req, timeout=5) as response:
                self.assertEqual(response.status, 200)
        finally:
            main.CFG.allow_remote = old

    def test_cross_site_browser_request_is_rejected(self):
        body = json.dumps({"messages": []}).encode()
        req = urllib.request.Request(
            self.url + "/v1/chat/completions",
            data=body,
            headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 403)

    def test_dns_rebinding_host_is_rejected(self):
        req = urllib.request.Request(self.url + "/v1/models", headers={"Host": "rebind.example"})
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 403)


if __name__ == "__main__":
    unittest.main()
