"""Loopback integration checks for redirect behavior in tool fetch helpers."""
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

from tools import capture_witness_receipt, check_mirrors


class RedirectTests(unittest.TestCase):
    def _check(self, status, target, client):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def handle_request(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                seen.append((self.command, self.path, body))
                response_status = status if self.path == "/allowed" else 200
                self.send_response(response_status)
                if response_status != 200:
                    location = "/followed" if target == "relative" else (
                        f"http://localhost:{self.server.server_port}/followed"
                    )
                    self.send_header("Location", location)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            do_GET = handle_request
            do_POST = handle_request

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(
            target=lambda: server.serve_forever(poll_interval=0.01), daemon=True
        )
        thread.start()
        url = f"http://127.0.0.1:{server.server_port}/allowed"
        body = b'{"synthetic":"checkpoint"}' if client == "capture-post" else None
        try:
            # Relax only the initial URL guard for synthetic loopback HTTP.
            # The actual opener and redirect handler remain under test.
            if client.startswith("capture"):
                with patch.object(capture_witness_receipt, "check_url_allowed", return_value=None):
                    result = capture_witness_receipt.request(
                        url, {"127.0.0.1"}, timeout=2, body=body,
                        content_type="application/json" if body is not None else None,
                    )
                expected_status = 200 if (body is None or status in (200, 301, 302, 303)) else status
                self.assertEqual(result["status"], expected_status)
                self.assertEqual(result["body"], b'{"ok":true}')
            else:
                with patch.object(check_mirrors, "_check_url_allowed", return_value=None):
                    self.assertEqual(check_mirrors._fetch_json(url, 2, frozenset({"127.0.0.1"})), {"ok": True})
            request_method = "POST" if body is not None else "GET"
            if status == 200:
                self.assertEqual(seen, [(request_method, "/allowed", body or b"")])
            elif body is not None and status in (307, 308):
                self.assertEqual(seen, [(request_method, "/allowed", body or b"")])
            else:
                follow_method = "GET" if body is not None else request_method
                self.assertEqual(
                    seen,
                    [
                        (request_method, "/allowed", body or b""),
                        (follow_method, "/followed", b""),
                    ],
                )
        finally:
            server.shutdown()
            thread.join(timeout=2)
            server.server_close()
            self.assertFalse(thread.is_alive())

    def test_redirects_are_followed_when_allowlisted(self):
        for client in ("capture-get", "mirror"):
            for target in ("relative", "cross-host"):
                for status in (301, 302, 303, 307, 308):
                    with self.subTest(client=client, target=target, status=status):
                        self._check(status, target, client)

    def test_post_redirects_follow_for_301_302_303(self):
        for target in ("relative", "cross-host"):
            for status in (301, 302, 303):
                with self.subTest(target=target, status=status):
                    self._check(status, target, "capture-post")

    def test_successful_requests_still_work(self):
        for client in ("capture-get", "capture-post", "mirror"):
            with self.subTest(client=client):
                self._check(200, "relative", client)
