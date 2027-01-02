#!/usr/bin/env python3
"""Capture an external witness receipt for a checkpoint, and record what happened.

Submits a checkpoint file verbatim to a witness, reads the receipt back by log
id and by digest, writes the response bodies, a capture manifest, the offline
verification result and SHA256SUMS into one evidence directory.

Every recorded status, timestamp and hash comes from an observed response. A
request that fails is recorded as it failed. Nothing here reconstructs a field
from a later artifact: the September 7, 2026 capture was assembled by hand and
lost a POST status to a local logging error, which then had to be labelled as
inferred in its manifest. This tool exists so the provenance record is a
transcript rather than a reconstruction.

The manifest and SHA256SUMS are integrity aids for the packet, not signed
witness statements. Only tools/verify_witness_receipt.py establishes the
cryptographic binding, and it runs here over the captured bytes.

Usage:
    python tools/capture_witness_receipt.py \
      --checkpoint docs/evidence/witness-2026-09-07/checkpoint-1.json \
      --out docs/evidence/witness-2026-09-12 \
      --witness-base https://witness.agentactioncapsule.org \
      --expected-log-id trace-registry/v1 \
      --registry-key HEX --witness-key HEX \
      [--did-url https://anchor.agentactioncapsule.org/.well-known/did.json] \
      [--source-commit SHA] [--source-path registry/2026/09/01.ndjson] \
      [--timeout 30]

Exit codes:
    0  Captured, and the receipt verified offline against the pinned keys.
    1  Captured, but verification failed or a request did not return 200. The
       directory still holds whatever was observed, including the failure.
    2  Bad arguments, unreadable checkpoint, or a refused URL.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import verify_witness_receipt as vwr

CHECKPOINT_CONTENT_TYPE = 'application/cll-checkpoint+json'
UA = 'trace-registry/capture-witness-receipt (github.com/agentrust-io/trace-registry)'
CHECKPOINT_FILENAME = 'checkpoint-1.json'
POST_FILENAME = 'witness-post.json'
READBACK_FILENAME = 'witness-readback.json'
INCLUSION_FILENAME = 'witness-inclusion.json'
DID_FILENAME = 'witness-did.json'
MANIFEST_FILENAME = 'capture-manifest.json'
VERIFICATION_FILENAME = 'verification.json'
SUMS_FILENAME = 'SHA256SUMS'
_UNICODE_DOTS_RE = re.compile(r"[\u3002\uff0e\uff61]")
_NUMERIC_IPV4_LABEL_RE = re.compile(r"^(?:[0-9]+|0[xX][0-9a-fA-F]+)$")


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def witness_key_id(key_hex):
    """The witness's own key id: first 16 hex characters of SHA-256(raw public key)."""
    return hashlib.sha256(bytes.fromhex(key_hex)).hexdigest()[:16]


def _format_origin(origin):
    scheme, host, port = origin
    return f"{scheme}://{host}:{port}"


def _canonical_host(raw_host):
    host = raw_host.strip().strip("[]")
    if not host:
        raise ValueError("URL has no host")
    if isinstance(_ip_literal(host), ipaddress.IPv6Address):
        return host.lower()
    host = _UNICODE_DOTS_RE.sub(".", host).rstrip(".")
    if not host or "" in host.split("."):
        raise ValueError("invalid hostname: " + repr(raw_host))
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("invalid hostname: " + repr(raw_host)) from exc
    return host.lower()


def _url_origin(url):
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    host = _canonical_host(parsed.hostname or "")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("invalid port: " + str(exc)) from exc
    if port is None:
        if scheme == "https":
            port = 443
        elif scheme == "http":
            port = 80
        else:
            raise ValueError(f"scheme {scheme!r} has no default port")
    if not 1 <= port <= 65535:
        raise ValueError("invalid port: " + str(port))
    return scheme, host, port


def _origin_from_allowlist_entry(entry):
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
        return _url_origin("https://" + candidate)
    except ValueError:
        return None


def _normalize_allowed_origins(allowed_hosts):
    origins = set()
    for entry in allowed_hosts:
        origin = _origin_from_allowlist_entry(entry)
        if origin is not None:
            origins.add(origin)
    return frozenset(origins)


def _ip_literal(host):
    try:
        return ipaddress.ip_address(host.strip('[]'))
    except ValueError:
        return None


def _is_non_canonical_numeric_ipv4(host):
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


def _is_non_global_ip(host):
    ip = _ip_literal(host)
    if ip is None:
        return False
    return (not ip.is_global or ip.is_loopback or ip.is_link_local or ip.is_private
            or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def _is_internal_hostname(host):
    if _ip_literal(host) is not None:
        return False
    normalized = host.lower().rstrip('.')
    if not normalized:
        return False
    return (normalized == 'localhost'
            or normalized == 'metadata.google.internal'
            or normalized.endswith('.localhost')
            or normalized.endswith('.local')
            or normalized.endswith('.internal')
            or '.' not in normalized)


def check_url_allowed(url, allowed_hosts):
    """Return None if url is safe to fetch, else a rejection reason.

    Mirrors the guard in check_mirrors.py. Validation is literal-origin
    pre-connect policy (scheme, host, effective_port) only. It does not resolve
    DNS and does not attest where a hostname will resolve at runtime.
    """
    try:
        scheme, host, port = _url_origin(url)
    except ValueError as exc:
        return 'cannot parse URL: ' + str(exc)
    if scheme != 'https':
        return 'scheme ' + repr(scheme) + ' not allowed (https only)'
    if _is_non_canonical_numeric_ipv4(host):
        return 'non-canonical numeric IPv4 host ' + repr(host) + ' not allowed'
    if _is_non_global_ip(host):
        return 'non-global IP literal ' + repr(host) + ' not allowed'
    if _is_internal_hostname(host):
        return 'internal hostname ' + repr(host) + ' not allowed'
    origins = _normalize_allowed_origins(allowed_hosts)
    target = (scheme, host, port)
    if target not in origins:
        return (
            'origin ' + repr(_format_origin(target))
            + ' not in allowlist ' + repr(sorted(_format_origin(o) for o in origins))
        )
    return None


def _loads_strict(raw):
    def _unique(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError('duplicate JSON key: ' + k)
            out[k] = v
        return out

    def _no_nonfinite(token):
        raise ValueError('non-finite JSON constant: ' + token)

    text = raw.decode('utf-8') if isinstance(raw, (bytes, bytearray)) else raw
    return json.loads(text, object_pairs_hook=_unique, parse_constant=_no_nonfinite)


def _make_redirect_handler(allowed_hosts):
    class _AllowlistRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            reason = check_url_allowed(newurl, allowed_hosts)
            if reason is not None:
                raise urllib.error.HTTPError(
                    req.full_url, code,
                    'refusing redirect to ' + newurl + ': ' + reason,
                    headers, fp,
                )
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    return _AllowlistRedirectHandler()


def _build_opener(allowed_hosts):
    return urllib.request.build_opener(_make_redirect_handler(allowed_hosts))


def request(url, allowed_hosts, *, timeout, body=None, content_type=None, opener=None):
    """Perform one request and return an observation of what came back.

    Never raises for an HTTP error status or a transport failure. The caller
    records the observation either way, because a failed request is part of the
    capture rather than a reason to lose it.
    """
    reason = check_url_allowed(url, allowed_hosts)
    if reason is not None:
        raise ValueError('refusing to fetch ' + url + ': ' + reason)
    headers = {'User-Agent': UA, 'Accept': 'application/json'}
    if content_type is not None:
        headers['Content-Type'] = content_type
    req = urllib.request.Request(url, data=body, headers=headers,
                                 method='POST' if body is not None else 'GET')
    observation = {'method': req.get_method(), 'url': url}
    if opener is not None:
        open_fn = opener.open if hasattr(opener, 'open') else opener
    else:
        open_fn = _build_opener(allowed_hosts).open
    try:
        with open_fn(req, timeout=timeout) as response:
            observation['status'] = response.status
            observation['body'] = response.read()
    except urllib.error.HTTPError as exc:
        observation['status'] = exc.code
        observation['body'] = exc.read()
    except (urllib.error.URLError, OSError, ValueError) as exc:
        observation['status'] = None
        observation['body'] = None
        observation['error'] = type(exc).__name__ + ': ' + str(exc)
    observation['captured_at'] = now_iso()
    return observation


def receipt_of(body):
    """The receipt_b64 a response carries, or None if it carries none."""
    if not body:
        return None
    try:
        parsed = _loads_strict(body)
    except ValueError:
        return None
    return parsed.get('receipt_b64') if isinstance(parsed, dict) else None


def write_sums(out):
    """Write SHA256SUMS over every file in the directory except itself.

    LF endings: sha256sum -c cannot open a filename that ends in a carriage
    return, and the September 7 packet shipped its sums file with CRLF.
    """
    lines = []
    for path in sorted(p for p in out.iterdir() if p.is_file() and p.name != SUMS_FILENAME):
        lines.append(hashlib.sha256(path.read_bytes()).hexdigest() + '  ' + path.name)
    (out / SUMS_FILENAME).write_bytes(('\n'.join(lines) + '\n').encode())


def checkpoint_from_registry_entry(path, batch_id=None):
    """Return (checkpoint_bytes, batch_id) for the entry's mmr_checkpoint.

    A checkpoint is published nested inside a registry entry line, so capturing
    one used to mean extracting it into a file by hand first. That is the step
    where a capture goes wrong quietly: send the whole entry and the witness
    registers a digest over the wrong object, and nothing downstream says so
    because the digest it returns is consistent with what it was given.

    Re-serializing is safe. The witness registers the signing-body digest,
    which is computed from the nine signed fields rather than from these bytes,
    so whitespace here cannot change the entry hash or dodge the witness's
    deduplication. Sorted-key compact JSON is used so the same checkpoint
    always produces the same file.
    """
    entries = []
    for lineno, line in enumerate(Path(path).read_text(encoding='utf-8').splitlines(), 1):
        if not line.strip():
            continue
        try:
            entry = _loads_strict(line)
        except (json.JSONDecodeError, ValueError) as exc:
            raise SystemExit('error: ' + str(path) + ':' + str(lineno) + ': invalid JSON: ' + str(exc))
        if not isinstance(entry, dict):
            raise SystemExit('error: ' + str(path) + ':' + str(lineno) + ': entry is not a JSON object')
        if batch_id is not None and entry.get('batch_id') != batch_id:
            continue
        if isinstance(entry.get('mmr_checkpoint'), dict):
            entries.append(entry)

    if not entries:
        raise SystemExit('error: no entry with an mmr_checkpoint found in ' + str(path)
                         + (' for batch_id ' + repr(batch_id) if batch_id else ''))
    if len(entries) > 1:
        raise SystemExit('error: ' + str(path) + ' carries ' + str(len(entries))
                         + ' checkpointed entries; select one with --batch-id')

    entry = entries[0]
    checkpoint = entry['mmr_checkpoint']
    missing = [field for field in vwr.FIELDS if field not in checkpoint]
    if missing:
        raise SystemExit('error: checkpoint is missing signed field(s): ' + ', '.join(missing))
    encoded = json.dumps(checkpoint, sort_keys=True, separators=(',', ':'),
                         ensure_ascii=True).encode('ascii')
    return encoded, entry.get('batch_id')


def capture(*, out, witness_base, expected_log_id, registry_key, witness_key,
            checkpoint_path=None, checkpoint_bytes=None, did_url=None,
            source_commit=None, source_path=None, timeout=30, opener=None,
            expected_witness_issuer=None):
    if (checkpoint_path is None) == (checkpoint_bytes is None):
        raise SystemExit('error: pass exactly one of checkpoint_path or checkpoint_bytes')
    if checkpoint_bytes is None:
        checkpoint_bytes = checkpoint_path.read_bytes()
    checkpoint = _loads_strict(checkpoint_bytes)
    digest = vwr.signing_body_digest(vwr.signing_body(checkpoint)).hex()

    base = witness_base.rstrip('/')
    witness_origin = _origin_from_allowlist_entry(base)
    if witness_origin is None:
        raise ValueError('invalid witness_base URL: ' + base)
    witness_allowed = frozenset({witness_origin})
    base_reason = check_url_allowed(base + '/checkpoints', witness_allowed)
    if base_reason is not None:
        raise ValueError('refusing witness_base ' + base + ': ' + base_reason)

    did_allowed = frozenset()
    if did_url:
        did_origin = _origin_from_allowlist_entry(did_url)
        if did_origin is None:
            raise ValueError('invalid did_url: ' + did_url)
        did_allowed = frozenset({did_origin})
        did_reason = check_url_allowed(did_url, did_allowed)
        if did_reason is not None:
            raise ValueError('refusing did_url ' + did_url + ': ' + did_reason)

    out.mkdir(parents=True, exist_ok=True)
    (out / CHECKPOINT_FILENAME).write_bytes(checkpoint_bytes)

    planned = [
        (POST_FILENAME, base + '/checkpoints', checkpoint_bytes, witness_allowed),
        (READBACK_FILENAME, base + '/checkpoints/' + urllib.parse.quote(expected_log_id),
         None, witness_allowed),
        (INCLUSION_FILENAME, base + '/v1/inclusion/' + digest, None, witness_allowed),
    ]
    if did_url:
        planned.append((DID_FILENAME, did_url, None, did_allowed))

    events = []
    failures = []
    for filename, url, body, allowed_hosts in planned:
        observation = request(url, allowed_hosts, timeout=timeout, body=body,
                              content_type=CHECKPOINT_CONTENT_TYPE if body is not None else None,
                              opener=opener)
        event = {'method': observation['method'], 'url': url, 'status': observation['status'],
                 'response_file': filename, 'captured_at': observation['captured_at']}
        if observation['body'] is None:
            event['error'] = observation.get('error', 'no response body')
            failures.append(filename + ': ' + event['error'])
        else:
            (out / filename).write_bytes(observation['body'])
            event['sha256'] = hashlib.sha256(observation['body']).hexdigest()
            if observation['status'] != 200:
                failures.append(filename + ': HTTP ' + str(observation['status']))
        events.append(event)

    carriers = [name for name, _, _, _ in planned if name != DID_FILENAME]
    receipts = {name: receipt_of((out / name).read_bytes()) for name in carriers
                if (out / name).exists()}
    identical = (len(receipts) == len(carriers)
                 and None not in receipts.values()
                 and len(set(receipts.values())) == 1)

    verification = {'verified': False, 'error': 'no POST response body to verify'}
    if (out / POST_FILENAME).exists():
        try:
            verification = vwr.verify(checkpoint, vwr.load_json(out / POST_FILENAME),
                                      registry_key=registry_key, witness_key=witness_key,
                                      expected_log_id=expected_log_id,
                                      expected_witness_issuer=expected_witness_issuer)
        except Exception as exc:  # a malformed response is a result, not a crash
            verification = {'verified': False, 'error': type(exc).__name__ + ': ' + str(exc)}

    manifest = {
        'source_commit': source_commit,
        'source_path': source_path,
        'request_sha256': hashlib.sha256(checkpoint_bytes).hexdigest(),
        'checkpoint_signing_digest': digest,
        'expected_log_id': expected_log_id,
        'registry_signature_verified': bool(verification.get('checks', {}).get('checkpoint_signature')),
        'witness_key_hex': witness_key,
        'witness_key_id': witness_key_id(witness_key),
        'receipt_bytes_identical_across_responses': identical,
        'events': events,
    }

    if expected_witness_issuer is not None:
        manifest['expected_witness_issuer'] = expected_witness_issuer

    (out / VERIFICATION_FILENAME).write_bytes((json.dumps(verification, indent=2) + '\n').encode())
    (out / MANIFEST_FILENAME).write_bytes((json.dumps(manifest, indent=2) + '\n').encode())
    write_sums(out)

    print(json.dumps({'out': str(out), 'verified': verification.get('verified', False),
                      'receipt_bytes_identical_across_responses': identical,
                      'failures': failures}, indent=2))
    if failures:
        print('requests that did not return 200: ' + '; '.join(failures), file=sys.stderr)
    if not identical:
        print('captured responses do not all carry the same receipt bytes', file=sys.stderr)
    return 0 if verification.get('verified') and not failures and identical else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--checkpoint', help='checkpoint JSON file, sent verbatim')
    source.add_argument('--registry-entry',
                        help='registry .ndjson file; the entry\'s mmr_checkpoint is '
                             'extracted and sent, so capturing a published '
                             'checkpoint takes no hand-editing')
    parser.add_argument('--batch-id',
                        help='select one entry from a multi-line registry file')
    parser.add_argument('--out', required=True, help='evidence directory to write')
    parser.add_argument('--witness-base', required=True, help='https base URL of the witness')
    parser.add_argument('--expected-log-id', required=True)
    parser.add_argument('--registry-key', required=True,
                        help='independently accepted raw Ed25519 public key, hex')
    parser.add_argument('--witness-key', required=True,
                        help='independently accepted raw Ed25519 public key, hex')
    parser.add_argument('--expected-witness-issuer',
                        help='independently accepted issuer (required when receipt carries iss)')
    parser.add_argument('--did-url', help='witness DID document to record alongside the capture')
    parser.add_argument('--source-commit', help='registry commit the checkpoint came from')
    parser.add_argument('--source-path', help='registry path the checkpoint came from')
    parser.add_argument('--timeout', type=int, default=30)
    args = parser.parse_args(argv)

    checkpoint_path = checkpoint_bytes = None
    source_path = args.source_path
    if args.registry_entry:
        checkpoint_bytes, _ = checkpoint_from_registry_entry(
            Path(args.registry_entry), args.batch_id)
        # The entry file is where the checkpoint actually came from, so record
        # it unless the caller named something else. A capture manifest whose
        # provenance field is empty is a manifest a reader cannot re-walk.
        if source_path is None:
            source_path = args.registry_entry
    else:
        checkpoint_path = Path(args.checkpoint)

    try:
        return capture(checkpoint_path=checkpoint_path, checkpoint_bytes=checkpoint_bytes,
                       out=Path(args.out),
                       witness_base=args.witness_base, expected_log_id=args.expected_log_id,
                       registry_key=args.registry_key, witness_key=args.witness_key,
                       expected_witness_issuer=args.expected_witness_issuer,
                       did_url=args.did_url, source_commit=args.source_commit,
                       source_path=source_path, timeout=args.timeout)
    except (OSError, ValueError) as exc:
        print(type(exc).__name__ + ': ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
