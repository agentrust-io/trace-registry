"""Loopback-free integration checks for redirect behavior in tool fetch helpers."""

from __future__ import annotations

import email.message
import io
import sys
import unittest
import urllib.request
import urllib.response
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import capture_witness_receipt
import check_mirrors


class RedirectTests(unittest.TestCase):
    def _check(self, status: int, target: str, client: str):
        host = "witness.example" if client.startswith("capture") else "api.github.com"
        second_host = (
            "witness-mirror.example"
            if client.startswith("capture")
            else "raw.githubusercontent.com"
        )
        start_url = f"https://{host}/allowed"
        followed_url = (
            f"https://{host}/followed"
            if target == "relative"
            else f"https://{second_host}/followed"
        )
        location = "/followed" if target == "relative" else followed_url
        body = b'{"synthetic":"checkpoint"}' if client == "capture-post" else None
        seen: list[tuple[str, str, bytes]] = []

        class FakeNetwork(urllib.request.BaseHandler):
            handler_order = 100

            def https_open(self, req):
                payload = req.data or b""
                seen.append((req.get_method(), req.full_url, payload))
                headers = email.message.Message()
                response_status = status if req.full_url == start_url else 200
                if response_status != 200:
                    headers["Location"] = location
                response = urllib.response.addinfourl(
                    io.BytesIO(b'{"ok":true}'), headers, req.full_url, response_status
                )
                response.msg = "OK" if response_status == 200 else "Found"
                return response

        allowed = frozenset({("https", host, 443), ("https", second_host, 443)})
        if client.startswith("capture"):
            opener = urllib.request.build_opener(
                FakeNetwork(), capture_witness_receipt._make_redirect_handler(allowed)
            )
            result = capture_witness_receipt.request(
                start_url,
                allowed,
                timeout=2,
                body=body,
                content_type="application/json" if body is not None else None,
                opener=opener,
            )
            expected_status = 200 if (body is None or status in (200, 301, 302, 303)) else status
            self.assertEqual(result["status"], expected_status)
            self.assertEqual(result["body"], b'{"ok":true}')
        else:
            real_build_opener = urllib.request.build_opener

            def fake_build_opener(*handlers):
                return real_build_opener(FakeNetwork(), *handlers)

            with patch.object(check_mirrors.urllib.request, "build_opener", side_effect=fake_build_opener):
                self.assertEqual(check_mirrors._fetch_json(start_url, 2, allowed), {"ok": True})

        request_method = "POST" if body is not None else "GET"
        if status == 200 or (body is not None and status in (307, 308)):
            self.assertEqual(seen, [(request_method, start_url, body or b"")])
            return
        follow_method = "GET" if body is not None else request_method
        self.assertEqual(
            seen,
            [
                (request_method, start_url, body or b""),
                (follow_method, followed_url, b""),
            ],
        )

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
