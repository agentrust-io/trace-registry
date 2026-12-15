"""Tests for tools/check_mirrors.py."""

from __future__ import annotations

import email.message
import io
import json
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
import urllib.response
from io import StringIO
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import check_mirrors


CANONICAL_SHA = "abc123def456abc123def456abc123def456abc1"
MIRROR_SHA_SYNC = CANONICAL_SHA
MIRROR_SHA_BEHIND = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"


def _fake_mirrors_json(mirrors=None) -> dict:
    return {
        "canonical": {
            "name": "canonical",
            "github": "agentrust-io/trace-registry",
            "head_api": "https://api.github.com/repos/agentrust-io/trace-registry/commits/HEAD",
            "contact": "imransiddique@live.com",
        },
        "mirrors": mirrors or [],
    }


def _mirror_entry(name="TestMirror", github="test-org/trace-registry-mirror", sha=None):
    sha = sha or MIRROR_SHA_SYNC
    return {
        "name": name,
        "github": github,
        "clone_url": f"https://github.com/{github}.git",
        "head_api": f"https://api.github.com/repos/{github}/commits/HEAD",
        "contact": "test@example.com",
        "_test_sha": sha,
    }


def _make_fetch_side_effect(canonical_sha, mirror_shas: dict):
    """Return a side_effect fn for _fetch_json that resolves by URL."""
    def side_effect(url, timeout, allowed_hosts=None):
        if "agentrust-io/trace-registry" in url:
            return {"sha": canonical_sha}
        for github, sha in mirror_shas.items():
            if github.replace("/", "%2F") in url or github in url:
                return {"sha": sha}
        raise urllib.error.URLError("no mock for " + url)
    return side_effect


class TestNoMirrors(unittest.TestCase):
    def _run(self, config, extra_argv=None):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False, encoding="utf-8"
        ) as f:
            json.dump(config, f)
            tmp = Path(f.name)
        orig = check_mirrors.MIRRORS_JSON
        check_mirrors.MIRRORS_JSON = tmp
        try:
            rc = check_mirrors.main(extra_argv or [])
        finally:
            check_mirrors.MIRRORS_JSON = orig
            tmp.unlink(missing_ok=True)
        return rc

    def test_no_mirrors_exits_0(self):
        rc = self._run(_fake_mirrors_json([]))
        self.assertEqual(rc, 0)

    def test_no_mirrors_json_output(self):
        rc = self._run(_fake_mirrors_json([]), ["--json"])
        self.assertEqual(rc, 0)


class TestMirrorCheck(unittest.TestCase):
    def _run_with_mirrors(self, mirrors_list, canonical_sha=CANONICAL_SHA, argv=None):
        config = _fake_mirrors_json(mirrors_list)
        mirror_shas = {
            m["github"]: m.get("_test_sha", canonical_sha)
            for m in mirrors_list
        }

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False, encoding="utf-8"
        ) as f:
            json.dump(config, f)
            tmp = Path(f.name)

        orig = check_mirrors.MIRRORS_JSON
        check_mirrors.MIRRORS_JSON = tmp
        try:
            with patch.object(
                check_mirrors,
                "_fetch_json",
                side_effect=_make_fetch_side_effect(canonical_sha, mirror_shas),
            ):
                rc = check_mirrors.main(argv or [])
        finally:
            check_mirrors.MIRRORS_JSON = orig
            tmp.unlink(missing_ok=True)
        return rc

    def test_in_sync_mirror_exits_0(self):
        m = _mirror_entry(sha=CANONICAL_SHA)
        rc = self._run_with_mirrors([m])
        self.assertEqual(rc, 0)

    def test_diverged_mirror_exits_1(self):
        m = _mirror_entry(sha=MIRROR_SHA_BEHIND)
        rc = self._run_with_mirrors([m])
        self.assertEqual(rc, 1)

    def test_two_mirrors_both_in_sync(self):
        m1 = _mirror_entry("Mirror A", "org-a/trace-mirror", CANONICAL_SHA)
        m2 = _mirror_entry("Mirror B", "org-b/trace-mirror", CANONICAL_SHA)
        rc = self._run_with_mirrors([m1, m2])
        self.assertEqual(rc, 0)

    def test_one_of_two_diverged_exits_1(self):
        m1 = _mirror_entry("Mirror A", "org-a/trace-mirror", CANONICAL_SHA)
        m2 = _mirror_entry("Mirror B", "org-b/trace-mirror", MIRROR_SHA_BEHIND)
        rc = self._run_with_mirrors([m1, m2])
        self.assertEqual(rc, 1)

    def test_unreachable_mirror_exits_1(self):
        m = _mirror_entry()
        config = _fake_mirrors_json([m])
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False, encoding="utf-8"
        ) as f:
            json.dump(config, f)
            tmp = Path(f.name)

        orig = check_mirrors.MIRRORS_JSON
        check_mirrors.MIRRORS_JSON = tmp

        def fetch_side(url, timeout, allowed_hosts=None):
            if "agentrust-io" in url:
                return {"sha": CANONICAL_SHA}
            raise urllib.error.URLError("connection refused")

        try:
            with patch.object(check_mirrors, "_fetch_json", side_effect=fetch_side):
                rc = check_mirrors.main([])
        finally:
            check_mirrors.MIRRORS_JSON = orig
            tmp.unlink(missing_ok=True)

        self.assertEqual(rc, 1)

    def test_json_output_in_sync(self):
        m = _mirror_entry(sha=CANONICAL_SHA)
        config = _fake_mirrors_json([m])
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False, encoding="utf-8"
        ) as f:
            json.dump(config, f)
            tmp = Path(f.name)

        orig = check_mirrors.MIRRORS_JSON
        check_mirrors.MIRRORS_JSON = tmp
        captured = StringIO()

        def fetch_side(url, timeout, allowed_hosts=None):
            return {"sha": CANONICAL_SHA}

        try:
            with patch.object(check_mirrors, "_fetch_json", side_effect=fetch_side):
                with patch("sys.stdout", captured):
                    rc = check_mirrors.main(["--json"])
        finally:
            check_mirrors.MIRRORS_JSON = orig
            tmp.unlink(missing_ok=True)

        self.assertEqual(rc, 0)
        report = json.loads(captured.getvalue())
        self.assertTrue(report["ok"])
        self.assertEqual(report["mirrors"][0]["status"], "in_sync")

    def test_json_output_diverged(self):
        m = _mirror_entry(sha=MIRROR_SHA_BEHIND)
        config = _fake_mirrors_json([m])
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False, encoding="utf-8"
        ) as f:
            json.dump(config, f)
            tmp = Path(f.name)

        orig = check_mirrors.MIRRORS_JSON
        check_mirrors.MIRRORS_JSON = tmp
        captured = StringIO()

        def fetch_side(url, timeout, allowed_hosts=None):
            if "agentrust-io" in url:
                return {"sha": CANONICAL_SHA}
            return {"sha": MIRROR_SHA_BEHIND}

        try:
            with patch.object(check_mirrors, "_fetch_json", side_effect=fetch_side):
                with patch("sys.stdout", captured):
                    rc = check_mirrors.main(["--json"])
        finally:
            check_mirrors.MIRRORS_JSON = orig
            tmp.unlink(missing_ok=True)

        self.assertEqual(rc, 1)
        report = json.loads(captured.getvalue())
        self.assertFalse(report["ok"])
        self.assertEqual(report["mirrors"][0]["status"], "diverged")

    def test_mirror_filter_by_name(self):
        m1 = _mirror_entry("Alpha Mirror", "org-alpha/trace", CANONICAL_SHA)
        m2 = _mirror_entry("Beta Mirror", "org-beta/trace", MIRROR_SHA_BEHIND)
        # filter to Alpha only -- should pass
        rc = self._run_with_mirrors([m1, m2], argv=["--mirror", "alpha"])
        self.assertEqual(rc, 0)

    def test_mirror_filter_no_match_exits_2(self):
        m = _mirror_entry()
        rc = self._run_with_mirrors([m], argv=["--mirror", "nonexistent"])
        self.assertEqual(rc, 2)


class TestSSRFGuard(unittest.TestCase):
    """Fix #3: head_api fetches are restricted to https + a host allowlist."""

    def test_check_url_allowed_rejects_scheme_and_host(self):
        allowed = frozenset({("https", "api.github.com", 443)})
        self.assertIsNotNone(check_mirrors._check_url_allowed("http://api.github.com/x", allowed))
        self.assertIsNotNone(check_mirrors._check_url_allowed("file:///etc/passwd", allowed))
        self.assertIsNotNone(check_mirrors._check_url_allowed("https://169.254.169.254/x", allowed))
        self.assertIsNotNone(check_mirrors._check_url_allowed("https://evil.example.com/x", allowed))
        self.assertIsNone(check_mirrors._check_url_allowed("https://api.github.com/x", allowed))
        self.assertIsNotNone(check_mirrors._check_url_allowed("https://api.github.com:8443/x", allowed))

    def test_config_does_not_admit_non_global_ip_literals(self):
        for host in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "[::1]", "[fc00::1]"):
            with self.subTest(host=host):
                config = {"canonical": {"head_api": f"https://{host}/head"}}
                self.assertNotIn(
                    ("https", host.strip("[]"), 443),
                    check_mirrors._allowed_hosts_from_config(config),
                )
        hosts = check_mirrors._allowed_hosts_from_config(
            {"canonical": {"head_api": "https://8.8.8.8/head"}}
        )
        self.assertIn(("https", "8.8.8.8", 443), hosts)

    def test_non_canonical_numeric_ipv4_is_rejected_and_not_allowlisted(self):
        for host in (
            "0177.0.0.1",
            "08.0.0.1",
            "127.1",
            "127.0.1",
            "10.1",
            "0x7f.0.0.1",
            "0x7f000001",
            "0x100000000",
            "2130706433",
            "99999999999",
        ):
            with self.subTest(host=host):
                reason = check_mirrors._check_url_allowed(
                    f"https://{host}/head",
                    frozenset({host, ("https", host, 443)}),
                )
                self.assertIsNotNone(reason)
                self.assertIn("non-canonical numeric IPv4", reason)
                config = {"canonical": {"head_api": f"https://{host}/head"}}
                self.assertNotIn(
                    ("https", host, 443),
                    check_mirrors._allowed_hosts_from_config(config),
                )
        for hex_domain in ("face.cafe", "dead.beef", "cafe.babe"):
            with self.subTest(hex_domain=hex_domain):
                self.assertIsNone(
                    check_mirrors._check_url_allowed(
                        f"https://{hex_domain}/head", frozenset({hex_domain})
                    )
                )
                hosts = check_mirrors._allowed_hosts_from_config(
                    {"canonical": {"head_api": f"https://{hex_domain}/head"}}
                )
                self.assertIn(("https", hex_domain, 443), hosts)

    def test_idna_and_unicode_dot_loopback_or_internal_hosts_are_rejected(self):
        for host, expected in (
            ("１２７.０.０.１", "non-global IP literal"),
            ("１６９.２５４.１６９.２５４", "non-global IP literal"),
            ("０177.0.0.1", "non-canonical numeric IPv4"),
            ("metadata.google.internal。", "internal hostname"),
            ("localhost．", "internal hostname"),
            ("api｡internal", "internal hostname"),
            ("a..b.example", "cannot parse URL"),
        ):
            with self.subTest(host=host):
                reason = check_mirrors._check_url_allowed(
                    f"https://{host}/head",
                    frozenset({host, ("https", host, 443)}),
                )
                self.assertIsNotNone(reason)
                self.assertIn(expected, reason)
                config = {"canonical": {"head_api": f"https://{host}/head"}}
                self.assertEqual(
                    check_mirrors._allowed_hosts_from_config(config),
                    check_mirrors._BASE_ALLOWED_ORIGINS,
                )

    def test_explicit_allowlist_does_not_override_non_global_ip_refusal(self):
        for host in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "[::1]", "[fc00::1]"):
            with self.subTest(host=host):
                reason = check_mirrors._check_url_allowed(
                    f"https://{host}/head", frozenset({host.strip("[]")})
                )
                self.assertIsNotNone(reason)
                self.assertIn("non-global IP literal", reason)
        self.assertIsNone(check_mirrors._check_url_allowed(
            "https://8.8.8.8/head", frozenset({"8.8.8.8"})
        ))

    def test_check_url_allowed_rejects_internal_or_single_label_hostnames(self):
        for host in (
            "localhost",
            "svc.localhost",
            "svc.local",
            "metadata.google.internal",
            "api.internal",
            "singlelabel",
        ):
            with self.subTest(host=host):
                reason = check_mirrors._check_url_allowed(
                    f"https://{host}/head", frozenset({host})
                )
                self.assertIsNotNone(reason)
                self.assertIn("internal hostname", reason)

    def test_config_does_not_admit_internal_or_single_label_hostnames(self):
        hosts = check_mirrors._allowed_hosts_from_config(
            {
                "canonical": {"head_api": "https://localhost/head"},
                "mirrors": [
                    {"head_api": "https://metadata.google.internal/head"},
                    {"head_api": "https://runner.internal/head"},
                    {"head_api": "https://singlelabel/head"},
                ],
            }
        )
        self.assertNotIn(("https", "localhost", 443), hosts)
        self.assertNotIn(("https", "metadata.google.internal", 443), hosts)
        self.assertNotIn(("https", "runner.internal", 443), hosts)
        self.assertNotIn(("https", "singlelabel", 443), hosts)

    def test_allowlist_extended_from_config(self):
        config = _fake_mirrors_json([
            _mirror_entry("M", "org/m"),  # head_api on api.github.com
            {"name": "Custom", "head_api": "https://mirror.example.org:8443/commits/HEAD"},
        ])
        hosts = check_mirrors._allowed_hosts_from_config(config)
        self.assertIn(("https", "api.github.com", 443), hosts)
        self.assertIn(("https", "mirror.example.org", 8443), hosts)
        self.assertNotIn(("https", "evil.example.com", 443), hosts)

    def test_fetch_json_refuses_disallowed_url(self):
        with self.assertRaises(ValueError):
            check_mirrors._fetch_json(
                "http://api.github.com/x", 5, frozenset({"api.github.com"})
            )
        with self.assertRaises(ValueError):
            check_mirrors._fetch_json(
                "https://evil.example.com/x", 5, frozenset({"api.github.com"})
            )

    def test_same_host_different_port_is_not_same_origin(self):
        allowed = frozenset({("https", "witness.example", 443)})
        self.assertIsNone(check_mirrors._check_url_allowed("https://witness.example/path", allowed))
        self.assertIsNotNone(check_mirrors._check_url_allowed("https://witness.example:8443/path", allowed))
        self.assertIsNotNone(check_mirrors._check_url_allowed("https://witness.example:2375/path", allowed))


class TestGetHeadSha(unittest.TestCase):
    def test_full_sha(self):
        with patch.object(check_mirrors, "_fetch_json", return_value={"sha": "a" * 40}):
            sha = check_mirrors._get_head_sha("https://example.com", 5, frozenset({"example.com"}))
        self.assertEqual(sha, "a" * 40)

    def test_missing_sha_raises(self):
        with patch.object(check_mirrors, "_fetch_json", return_value={"commit": {}}):
            with self.assertRaises(ValueError):
                check_mirrors._get_head_sha("https://example.com", 5, frozenset({"example.com"}))

    def test_too_short_sha_raises(self):
        for short_sha in ("abc", "a" * 7, "a" * 39):
            with patch.object(check_mirrors, "_fetch_json", return_value={"sha": short_sha}):
                with self.assertRaises(ValueError):
                    check_mirrors._get_head_sha("https://example.com", 5, frozenset({"example.com"}))

    def test_uppercase_sha_normalised_and_64_hex_accepted(self):
        with patch.object(check_mirrors, "_fetch_json", return_value={"sha": "A" * 40}):
            sha40 = check_mirrors._get_head_sha("https://example.com", 5, frozenset({"example.com"}))
        self.assertEqual(sha40, "a" * 40)
        with patch.object(check_mirrors, "_fetch_json", return_value={"sha": "B" * 64}):
            sha64 = check_mirrors._get_head_sha("https://example.com", 5, frozenset({"example.com"}))
        self.assertEqual(sha64, "b" * 64)

    def test_non_hex_sha_raises(self):
        with patch.object(check_mirrors, "_fetch_json", return_value={"sha": "z" * 40}):
            with self.assertRaises(ValueError):
                check_mirrors._get_head_sha("https://example.com", 5, frozenset({"example.com"}))

    def test_duplicate_keys_and_nonfinite_json_rejected(self):
        with self.assertRaises(ValueError):
            check_mirrors._loads_strict('{"sha": "aaaaaaa", "sha": "bbbbbbb"}')
        with self.assertRaises(ValueError):
            check_mirrors._loads_strict('{"sha": NaN}')
        with self.assertRaises(ValueError):
            check_mirrors._loads_strict('{"sha": Infinity}')

    def test_redirect_handler_rejects_disallowed_host_or_http(self):
        handler = check_mirrors._make_redirect_handler(frozenset({("https", "api.github.com", 443)}))
        import urllib.request

        req = urllib.request.Request("https://api.github.com/repos/x/y/commits/HEAD")
        with self.assertRaises(urllib.error.HTTPError):
            handler.redirect_request(
                req, None, 302, "Found", {}, "https://evil.example.com/commits/HEAD"
            )
        with self.assertRaises(urllib.error.HTTPError):
            handler.redirect_request(
                req, None, 302, "Found", {}, "http://api.github.com/repos/x/y/commits/HEAD"
            )
        with self.assertRaises(urllib.error.HTTPError):
            handler.redirect_request(
                req, None, 302, "Found", {}, "https://mirror.example.org/commits/HEAD"
            )
        with self.assertRaises(urllib.error.HTTPError):
            handler.redirect_request(
                req, None, 302, "Found", {}, "https://api.github.com:8443/repos/x/y/commits/HEAD"
            )
        follow = handler.redirect_request(
            req, None, 302, "Found", {}, "https://api.github.com/repos/x/y/commits/HEAD"
        )
        self.assertIsNotNone(follow)
        self.assertEqual(follow.full_url, "https://api.github.com/repos/x/y/commits/HEAD")


class TestFetchJsonRedirectFlow(unittest.TestCase):
    def test_fetch_json_follows_allowlisted_redirect(self):
        seen = []
        start_url = "https://api.github.com/start"
        final_url = "https://api.github.com/final"

        class FakeNetwork(urllib.request.BaseHandler):
            handler_order = 100

            def https_open(self, req):
                seen.append(req.full_url)
                headers = email.message.Message()
                if req.full_url == start_url:
                    headers["Location"] = final_url
                    resp = urllib.response.addinfourl(
                        io.BytesIO(b""), headers, req.full_url, 302
                    )
                    resp.msg = "Found"
                    return resp
                resp = urllib.response.addinfourl(
                    io.BytesIO(json.dumps({"sha": "a" * 40}).encode("utf-8")),
                    headers,
                    req.full_url,
                    200,
                )
                resp.msg = "OK"
                return resp

        real_build_opener = urllib.request.build_opener

        def fake_build_opener(*handlers):
            return real_build_opener(FakeNetwork(), *handlers)

        with patch.object(check_mirrors.urllib.request, "build_opener", side_effect=fake_build_opener):
            data = check_mirrors._fetch_json(
                start_url, 2, frozenset({("https", "api.github.com", 443)})
            )
        self.assertEqual(data["sha"], "a" * 40)
        self.assertEqual(seen, [start_url, final_url])



if __name__ == "__main__":
    unittest.main()
