#!/usr/bin/env python3
"""Check that all registered mirrors are in sync with the canonical repo.

Reads mirrors.json, fetches the HEAD commit SHA from each mirror's API
endpoint, and compares it to the canonical repo's HEAD. Reports divergence
and exits non-zero if any mirror is behind or has diverged.

Usage:
    python tools/check_mirrors.py [--mirror NAME] [--json] [--timeout N]

Options:
    --mirror NAME   Check only the mirror whose 'name' or 'github' field
                    contains NAME (case-insensitive substring match).
    --json          Emit a machine-readable JSON report instead of plain text.
    --timeout N     HTTP timeout in seconds (default: 15).

Exit codes:
    0  All mirrors are in sync with canonical (or no mirrors registered).
    1  One or more mirrors are behind, diverged, or unreachable.
    2  Bad arguments or unreadable mirrors.json.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
MIRRORS_JSON = REPO_ROOT / "mirrors.json"

UA = "trace-registry/check-mirrors (github.com/agentrust-io/trace-registry)"

# SSRF guard: even though mirrors.json is repo-controlled, enforce https and an
# origin allowlist before fetching. Origins are (scheme, host, effective_port),
# with 443 as the default https port. Validation is string-based pre-connect
# policy: it checks literal URL origins, not DNS resolution at connect time.
_BASE_ALLOWED_ORIGINS = frozenset(
    {
        ("https", "api.github.com", 443),
        ("https", "raw.githubusercontent.com", 443),
    }
)
_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$")
_UNICODE_DOTS_RE = re.compile(r"[\u3002\uff0e\uff61]")
_NUMERIC_IPV4_LABEL_RE = re.compile(r"^(?:[0-9]+|0[xX][0-9a-fA-F]+)$")


def _loads_strict(text: str) -> dict:
    def _unique(pairs: list[tuple[str, object]]) -> dict:
        out: dict = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON object key: {k!r}")
            out[k] = v
        return out

    def _no_nonfinite(token: str) -> object:
        raise ValueError(f"non-finite JSON constant is not allowed: {token}")

    parsed = json.loads(text, object_pairs_hook=_unique, parse_constant=_no_nonfinite)
    if not isinstance(parsed, dict):
        raise ValueError("expected a JSON object")
    return parsed


def _format_origin(origin: tuple[str, str, int]) -> str:
    scheme, host, port = origin
    return f"{scheme}://{host}:{port}"


def _canonical_host(raw_host: str) -> str:
    host = raw_host.strip().strip("[]")
    if not host:
        raise ValueError("URL has no host")
    if isinstance(_ip_literal(host), ipaddress.IPv6Address):
        return host.lower()
    host = _UNICODE_DOTS_RE.sub(".", host).rstrip(".")
    if not host or "" in host.split("."):
        raise ValueError(f"invalid hostname: {raw_host!r}")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError(f"invalid hostname: {raw_host!r}") from exc
    return host.lower()


def _url_origin(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    host = _canonical_host(parsed.hostname or "")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid port: {exc}") from exc
    if port is None:
        if scheme == "https":
            port = 443
        elif scheme == "http":
            port = 80
        else:
            raise ValueError(f"scheme {scheme!r} has no default port")
    if not 1 <= port <= 65535:
        raise ValueError(f"invalid port: {port}")
    return scheme, host, port


def _origin_from_allowlist_entry(entry: object) -> tuple[str, str, int] | None:
    if isinstance(entry, tuple) and len(entry) == 3:
        scheme, host, port = entry
        if not isinstance(scheme, str) or not isinstance(host, str) or type(port) is not int:
            return None
        scheme = scheme.lower()
        try:
            host = _canonical_host(host)
        except ValueError:
            return None
        if not 1 <= port <= 65535:
            return None
        return (scheme, host, port)
    if not isinstance(entry, str):
        return None
    candidate = entry.strip()
    if not candidate:
        return None
    if "://" in candidate:
        try:
            return _url_origin(candidate)
        except ValueError:
            return None
    try:
        return _url_origin(f"https://{candidate}")
    except ValueError:
        return None


def _normalize_allowed_origins(allowed_hosts: frozenset) -> frozenset[tuple[str, str, int]]:
    origins = set()
    for entry in allowed_hosts:
        origin = _origin_from_allowlist_entry(entry)
        if origin is not None:
            origins.add(origin)
    return frozenset(origins)


def _scope_allowlist_to_url(
    url: str, allowed_hosts: frozenset
) -> frozenset[tuple[str, str, int]]:
    origins = _normalize_allowed_origins(allowed_hosts)
    try:
        origin = _url_origin(url)
    except ValueError:
        return origins
    return frozenset({origin}) if origin in origins else origins


def _make_redirect_handler(allowed_hosts: frozenset) -> urllib.request.HTTPRedirectHandler:
    class _AllowlistRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            reason = _check_url_allowed(newurl, allowed_hosts)
            if reason is not None:
                raise urllib.error.HTTPError(
                    req.full_url, code, f"refusing redirect to {newurl}: {reason}", headers, fp
                )
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    return _AllowlistRedirectHandler()


def _ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


def _is_non_canonical_numeric_ipv4(host: str) -> bool:
    normalized = host.strip().strip("[]").lower().rstrip(".")
    if not normalized:
        return False
    labels = normalized.split(".")
    if len(labels) == 4 and all(label.isdigit() for label in labels):
        if any(len(label) > 1 and label.startswith("0") for label in labels):
            return True
    parsed = _ip_literal(normalized)
    if isinstance(parsed, ipaddress.IPv4Address):
        return normalized != str(parsed)
    if isinstance(parsed, ipaddress.IPv6Address):
        return False
    try:
        socket.inet_aton(normalized)
        return True
    except OSError:
        return 1 <= len(labels) <= 4 and all(
            bool(_NUMERIC_IPV4_LABEL_RE.fullmatch(label)) for label in labels
        )


def _is_non_global_ip(host: str) -> bool:
    ip = _ip_literal(host)
    if ip is None:
        return False
    return (
        not ip.is_global
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_private
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _is_internal_hostname(host: str) -> bool:
    if _ip_literal(host) is not None:
        return False
    normalized = host.lower().rstrip(".")
    if not normalized:
        return False
    return (
        normalized == "localhost"
        or normalized == "metadata.google.internal"
        or normalized.endswith(".localhost")
        or normalized.endswith(".local")
        or normalized.endswith(".internal")
        or "." not in normalized
    )


def _allowed_hosts_from_config(config: dict) -> frozenset:
    hosts = set(_BASE_ALLOWED_ORIGINS)
    entries = [config.get("canonical", {})] + list(config.get("mirrors", []))
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        api = entry.get("head_api")
        if not isinstance(api, str):
            continue
        try:
            origin = _url_origin(api)
        except ValueError:
            continue
        scheme, host, _port = origin
        if (
            scheme == "https"
            and host
            and not _is_non_canonical_numeric_ipv4(host)
            and not _is_non_global_ip(host)
            and not _is_internal_hostname(host)
        ):
            hosts.add(origin)
    return frozenset(hosts)


def _check_url_allowed(url: str, allowed_hosts: frozenset) -> str | None:
    """Return None if url is safe to fetch, else a rejection reason.

    Validation is literal-origin pre-connect policy only: ``(scheme, host,
    effective_port)`` is checked before any socket connect. It does not resolve
    DNS and does not attest where a hostname will resolve at runtime.
    """
    try:
        scheme, host, port = _url_origin(url)
    except ValueError as exc:
        return f"cannot parse URL: {exc}"
    if scheme != "https":
        return f"scheme {scheme!r} not allowed (https only)"
    if _is_non_canonical_numeric_ipv4(host):
        return f"non-canonical numeric IPv4 host {host!r} not allowed"
    if _is_non_global_ip(host):
        return f"non-global IP literal {host!r} not allowed"
    if _is_internal_hostname(host):
        return f"internal hostname {host!r} not allowed"
    origins = _normalize_allowed_origins(allowed_hosts)
    target = (scheme, host, port)
    if target not in origins:
        return (
            f"origin {_format_origin(target)!r} not in allowlist "
            f"{sorted(_format_origin(o) for o in origins)}"
        )
    return None


def _fetch_json(url: str, timeout: int, allowed_hosts: frozenset) -> dict:
    reason = _check_url_allowed(url, allowed_hosts)
    if reason is not None:
        raise ValueError(f"refusing to fetch {url}: {reason}")
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    opener = urllib.request.build_opener(_make_redirect_handler(allowed_hosts))
    with opener.open(req, timeout=timeout) as resp:  # noqa: S310
        return _loads_strict(resp.read().decode("utf-8"))


def _get_head_sha(api_url: str, timeout: int, allowed_hosts: frozenset) -> str:
    """Fetch the HEAD commit SHA from a mirror's API endpoint."""
    data = _fetch_json(api_url, timeout, _scope_allowlist_to_url(api_url, allowed_hosts))
    sha = data.get("sha")
    if not isinstance(sha, str) or not _SHA_RE.fullmatch(sha):
        raise ValueError(f"unexpected response shape: {list(data.keys())}")
    return sha.lower()


def _load_mirrors() -> dict:
    try:
        return _loads_strict(MIRRORS_JSON.read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"error: cannot read {MIRRORS_JSON}: {exc}", file=sys.stderr)
        sys.exit(2)
    except (json.JSONDecodeError, ValueError) as exc:
        print(f"error: invalid JSON in {MIRRORS_JSON}: {exc}", file=sys.stderr)
        sys.exit(2)


def _check_one(entry: dict, canonical_sha: str, timeout: int, allowed_hosts: frozenset) -> dict:
    name = entry.get("name", entry.get("github", "unknown"))
    api_url = entry.get("head_api", "")
    result: dict = {"name": name, "api_url": api_url}

    if not api_url:
        result.update({"status": "error", "detail": "no head_api configured"})
        return result

    try:
        mirror_sha = _get_head_sha(api_url, timeout, allowed_hosts)
    except urllib.error.URLError as exc:
        result.update({"status": "unreachable", "detail": str(exc)})
        return result
    except (ValueError, KeyError) as exc:
        result.update({"status": "error", "detail": str(exc)})
        return result

    result["mirror_sha"] = mirror_sha
    result["canonical_sha"] = canonical_sha

    if mirror_sha == canonical_sha:
        result["status"] = "in_sync"
    else:
        result["status"] = "diverged"
        result["detail"] = f"mirror={mirror_sha[:12]} canonical={canonical_sha[:12]}"

    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check TRACE Registry mirrors are in sync with the canonical repo."
    )
    parser.add_argument("--mirror", default=None, metavar="NAME",
                        help="check only mirrors matching this substring (case-insensitive)")
    parser.add_argument("--json", action="store_true", dest="as_json",
                        help="emit machine-readable JSON report")
    parser.add_argument("--timeout", type=int, default=15, metavar="N",
                        help="HTTP timeout in seconds (default: 15)")
    args = parser.parse_args(argv)

    config = _load_mirrors()
    canonical = config.get("canonical", {})
    mirrors = config.get("mirrors", [])
    allowed_hosts = _allowed_hosts_from_config(config)

    if not mirrors:
        msg = "no mirrors registered in mirrors.json; nothing to check"
        if args.as_json:
            print(json.dumps({"status": "no_mirrors", "detail": msg}))
        else:
            print(msg)
        return 0

    if args.mirror:
        needle = args.mirror.lower()
        mirrors = [
            m for m in mirrors
            if needle in m.get("name", "").lower()
            or needle in m.get("github", "").lower()
        ]
        if not mirrors:
            print(f"error: no mirror matching {args.mirror!r}", file=sys.stderr)
            return 2

    # Fetch canonical HEAD first
    canonical_api = canonical.get("head_api", "")
    if not canonical_api:
        print("error: canonical.head_api not set in mirrors.json", file=sys.stderr)
        return 2

    try:
        canonical_sha = _get_head_sha(canonical_api, args.timeout, allowed_hosts)
    except (urllib.error.URLError, ValueError) as exc:
        msg = f"cannot reach canonical repo API: {exc}"
        if args.as_json:
            print(json.dumps({"status": "error", "detail": msg}))
        else:
            print(f"error: {msg}", file=sys.stderr)
        return 1

    results = [_check_one(m, canonical_sha, args.timeout, allowed_hosts) for m in mirrors]

    failures = [r for r in results if r["status"] != "in_sync"]

    if args.as_json:
        print(json.dumps({
            "canonical_sha": canonical_sha,
            "mirrors": results,
            "ok": len(failures) == 0,
        }, indent=2))
    else:
        for r in results:
            status = r["status"]
            name = r["name"]
            detail = r.get("detail", "")
            if status == "in_sync":
                print(f"OK    {name} (sha {r.get('mirror_sha', '')[:12]})")
            elif status == "unreachable":
                print(f"FAIL  {name} -- unreachable: {detail}", file=sys.stderr)
            elif status == "diverged":
                print(f"FAIL  {name} -- diverged: {detail}", file=sys.stderr)
            else:
                print(f"FAIL  {name} -- error: {detail}", file=sys.stderr)

        if failures:
            print(
                f"\n{len(failures)}/{len(results)} mirror(s) failed. "
                "A diverged mirror may indicate a history-rewrite attempt on the canonical repo "
                "or a stale/broken mirror.",
                file=sys.stderr,
            )
            return 1
        print(f"all {len(results)} mirror(s) in sync (canonical sha {canonical_sha[:12]})")

    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
