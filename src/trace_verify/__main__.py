"""CLI entry point for trace-verify.

Three questions, one command each:

    trace-verify --claim CLAIM.json --proof PROOF.json --entry ENTRY.ndjson
        Is this claim anchored in the registry, and did its producer sign it?

    trace-verify chain ENTRY.ndjson [MORE...]
        Does the registry checkpoint chain hold, and does it still match the
        entries stored under it?

    trace-verify receipt --checkpoint CP.json --response POST.json
        Does an external witness's COSE receipt verify offline against keys
        you pin? Needs the witness extra: pip install "trace-verify[witness]".

Other forms of the inclusion check:

    trace-verify --claim CLAIM.json --proof PROOF.json --entry-url URL
    trace-verify --claim CLAIM.json --proof PROOF.json --entry ENTRY.ndjson --producers-dir ./producers
    python -m trace_verify ...

The inclusion check takes no subcommand name, so every invocation written
against 0.3.x keeps working unchanged.

By default the claim's Ed25519 signature is verified against the producer key
registry: exit code 0 means BOTH Merkle inclusion and the producer signature
verified. Pass --no-verify-signature to skip signature verification and check
inclusion only (prints a warning; inclusion alone does not prove the named
producer signed the claim).

Exit code 0: claim is proven included AND (unless --no-verify-signature) signed.
Exit code 1: inclusion proof or signature does not verify, or the producer key
             is missing / unloadable so the signature cannot be verified.
Exit code 2: bad arguments or unreadable files.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from trace_verify import __version__
from trace_verify._verify import (
    VINTAGE_CANONICALIZATION,
    decode_hash,
    loads_unique,
    resolve_leaf_subject,
    verify_inclusion,
)

# SSRF guard: only fetch registry entries over https from known registry hosts.
# This blocks file://, http://, and internal/metadata targets such as
# 169.254.169.254.
_ALLOWED_HOSTS = frozenset({"api.github.com", "raw.githubusercontent.com"})


def _check_url_allowed(url: str) -> str | None:
    """Return None if url is safe to fetch, else a rejection reason."""
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError as exc:
        return f"cannot parse URL: {exc}"
    if parsed.scheme != "https":
        return f"scheme {parsed.scheme!r} not allowed (https only)"
    host = (parsed.hostname or "").lower()
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None and (not ip.is_global or ip.is_multicast):
        return f"non-global IP literal {host!r} not allowed"
    if host not in _ALLOWED_HOSTS:
        return f"host {host!r} not in allowlist {sorted(_ALLOWED_HOSTS)}"
    return None


class _AllowlistRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only when its target passes the same allowlist.

    urllib follows redirects by default, so checking only the URL we were
    given let an allowlisted host send the fetch to http://, to a metadata
    address, or anywhere else. A same-host redirect (a renamed repository on
    raw.githubusercontent.com) still works.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        reason = _check_url_allowed(newurl)
        if reason is not None:
            raise urllib.error.HTTPError(
                req.full_url, code,
                f"refusing redirect to {newurl}: {reason}", headers, fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_AllowlistRedirectHandler)


def _load_json_file(path: Path) -> object:
    # ValueError covers JSONDecodeError and UnicodeDecodeError. RecursionError
    # is JSON nested deeper than the parser allows. Both used to escape as a
    # traceback instead of the exit 2 this command documents for bad input.
    try:
        return loads_unique(path.read_text(encoding="utf-8"))
    except OSError as exc:
        _die(f"cannot read {path}: {exc}")
    except (ValueError, RecursionError) as exc:
        _die(f"invalid JSON in {path}: {exc}")


def _fetch_url(url: str) -> str:
    reason = _check_url_allowed(url)
    if reason is not None:
        _die(f"refusing to fetch {url}: {reason}")
    try:
        with _OPENER.open(url, timeout=15) as resp:  # noqa: S310
            return resp.read().decode("utf-8")
    except urllib.error.URLError as exc:
        _die(f"cannot fetch {url}: {exc}")
    except UnicodeDecodeError as exc:
        _die(f"{url} is not UTF-8: {exc}")


def _load_entry(source: str, batch_id: str | None) -> dict:
    """Load a registry entry from a local file path or a URL."""
    if source.startswith("https://") or source.startswith("http://"):
        raw = _fetch_url(source)
    else:
        path = Path(source)
        try:
            raw = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            _die(f"cannot read {source}: {exc}")

    lines = [ln for ln in raw.splitlines() if ln.strip()]
    entries = []
    for ln in lines:
        try:
            entries.append(loads_unique(ln))
        except (ValueError, RecursionError) as exc:
            _die(f"invalid JSON line in entry source: {exc}")

    if batch_id is not None:
        entries = [e for e in entries if isinstance(e, dict) and e.get("batch_id") == batch_id]
        if not entries:
            _die(f"no entry with batch_id {batch_id!r} in {source}")

    if len(entries) != 1:
        _die(
            f"{source} contains {len(entries)} entries; "
            "use --batch-id to select one"
        )
    if not isinstance(entries[0], dict):
        _die(f"entry in {source} is not a JSON object")
    return entries[0]


def _producers_base_from_entry_url(entry_url: str) -> str | None:
    """Derive the producers/ base URL from a registry entry URL.

    Registry entries live under <root>/registry/YYYY/MM/DD.ndjson and producer
    keys under <root>/producers/. Deriving one from the other is what makes
    --entry-url enough on its own: fetching the entry without the key that
    signed it leaves the caller able to check inclusion and not authorship,
    which is the weaker half. Returns None when the URL is not shaped like a
    registry entry, and the derived URL is re-checked against the host
    allowlist before anything is fetched.
    """
    marker = "/registry/"
    if marker not in entry_url:
        return None
    return entry_url.rsplit(marker, 1)[0] + "/producers"


def _fetch_producer_key(base_url: str, producer_id: str, into: Path) -> str:
    """Fetch one producer key file into `into`, named as the loader expects.

    The file lands under the same name a clone would have, so the existing
    loader does the parsing and the producer_id validation that keeps a
    crafted id from escaping the directory. Returns the URL fetched.
    """
    from trace_verify._signature import is_valid_producer_id

    if not is_valid_producer_id(producer_id):
        _die(f"invalid producer id {producer_id!r}", code=1)
    filename = producer_id.replace("/", "-") + ".json"
    url = base_url.rstrip("/") + "/" + filename
    reason = _check_url_allowed(url)
    if reason is not None:
        _die(f"refusing to fetch producer key from {url}: {reason}")
    (into / filename).write_text(_fetch_url(url), encoding="utf-8")
    return url


def _die(msg: str, code: int = 2) -> None:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def _output(
    ok: bool, entry: dict, sig_result: bool | None, as_json: bool,
    canonicalization_id: str, key_source: str | None = None, leaf_subject: str = "unknown",
) -> None:
    if as_json:
        result: dict = {
            "verified": ok,
            "batch_id": entry.get("batch_id"),
            "merkle_root": entry.get("merkle_root"),
            "ts": entry.get("ts"),
            "canonicalization_id": canonicalization_id,
            "leaf_subject": leaf_subject,
            "leaf_subject_marked": "leaf_subject" in entry,
        }
        if sig_result is not None:
            result["signature_valid"] = sig_result
        if key_source is not None:
            result["producer_key_source"] = key_source
        print(json.dumps(result))
    elif ok:
        sig_note = ""
        if sig_result is True:
            sig_note = ", signature valid"
        elif sig_result is False:
            sig_note = ", signature INVALID"
        print(
            f"OK: claim is included in batch {entry.get('batch_id')!r} "
            f"(root {entry.get('merkle_root')}, ts {entry.get('ts')}, "
            f"canonicalization_id {canonicalization_id!r}, leaf_subject {leaf_subject!r}){sig_note}"
        )
        if key_source is not None:
            # A key fetched over the network is a different trust statement
            # from one already on disk, so say where it came from rather than
            # letting the OK line imply a local check.
            print(f"     producer key fetched from {key_source}")
    else:
        print(
            "FAIL: inclusion proof does not verify against the registry entry",
            file=sys.stderr,
        )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="trace-verify",
        description=(
            "Verify a TRACE claim inclusion proof against a registry entry. "
            "Exit code 0 means the signed claim was provably anchored in the "
            "registry at the entry timestamp."
        ),
    )
    p.add_argument("--version", action="version", version=f"trace-verify {__version__}")
    p.add_argument("--claim", required=True, metavar="FILE",
                   help="signed claim JSON file")
    p.add_argument("--proof", required=True, metavar="FILE",
                   help='inclusion proof file: {"leaf_index": int, "audit_path": [...]}')

    entry_group = p.add_mutually_exclusive_group(required=True)
    entry_group.add_argument("--entry", metavar="FILE",
                             help="registry entry file (single JSON object or .ndjson day file)")
    entry_group.add_argument("--entry-url", metavar="URL",
                             help="fetch the registry entry from this URL (e.g. a raw GitHub URL)")

    p.add_argument("--batch-id", default=None, metavar="ID",
                   help="select the entry with this batch_id from a multi-line day file")
    p.add_argument("--json", action="store_true", dest="as_json",
                   help="emit a machine-readable JSON result instead of plain text")

    p.add_argument("--no-verify-signature", action="store_true",
                   help=(
                       "DANGEROUS: skip verifying the claim's Ed25519 signature and "
                       "report success on Merkle inclusion alone. Inclusion proves the "
                       "claim was anchored, NOT that the named producer signed it."
                   ))
    producers_group = p.add_mutually_exclusive_group()
    producers_group.add_argument("--producers-dir", default=None, metavar="DIR",
                                 help=(
                                     "directory containing producer key .json files "
                                     "(default: producers/ relative to the current "
                                     "directory)"
                                 ))
    producers_group.add_argument("--producers-url", default=None, metavar="URL",
                                 help=(
                                     "base URL of the producers/ directory, e.g. a raw "
                                     "GitHub URL. Derived from --entry-url when neither "
                                     "producers option is given, so --entry-url alone "
                                     "needs no clone"
                                 ))
    return p


def _main_inclusion(argv: list[str] | None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    claim_path = Path(args.claim)
    try:
        claim_raw = claim_path.read_bytes()
        claim = loads_unique(claim_raw)
    except OSError as exc:
        _die(f"cannot read {claim_path}: {exc}")
    except (ValueError, RecursionError) as exc:
        _die(f"invalid JSON in {claim_path}: {exc}")
    proof = _load_json_file(Path(args.proof))

    entry_source = args.entry_url if args.entry_url else args.entry
    entry = _load_entry(entry_source, args.batch_id)

    sig_result: bool | None = None
    key_source: str | None = None
    canonicalization_id = entry.get("canonicalization_id", VINTAGE_CANONICALIZATION)

    try:
        if not isinstance(claim, dict):
            raise ValueError("claim is not a JSON object")
        if not isinstance(proof, dict):
            raise ValueError("proof is not a JSON object")
        leaf_subject = resolve_leaf_subject(entry, claim)
        raw_path = proof.get("audit_path")
        if not isinstance(raw_path, list):
            raise ValueError("proof.audit_path must be a list")
        leaf_index = proof.get("leaf_index")
        if type(leaf_index) is not int or leaf_index < 0:
            raise ValueError("proof.leaf_index must be a non-negative integer")
        leaf_count = entry.get("leaf_count")
        if type(leaf_count) is not int or leaf_count < 1:
            raise ValueError("entry.leaf_count must be a positive integer")
        audit_path = [decode_hash(h) for h in raw_path]
        merkle_root = decode_hash(entry.get("merkle_root"))
        ok = verify_inclusion(
            claim,
            leaf_index,
            audit_path,
            leaf_count,
            merkle_root,
            canonicalization_id=canonicalization_id,
            raw_bytes=claim_raw,
        )
    except ValueError as exc:
        if args.as_json:
            print(json.dumps({"verified": False, "error": f"{type(exc).__name__}: {exc}"}))
        else:
            print(f"FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    if args.no_verify_signature:
        # Loud warning: inclusion alone does not prove producer authenticity.
        print(
            "WARNING: --no-verify-signature is set. This checks Merkle inclusion "
            "ONLY and does NOT verify that the named producer signed this claim. "
            "Anyone who can get a claim anchored can forge the producer identity.",
            file=sys.stderr,
        )
    else:
        from trace_verify._signature import (
            is_valid_producer_id,
            verify_claim_against_registry,
        )

        producers_url = args.producers_url
        if producers_url is None and args.producers_dir is None and args.entry_url:
            producers_url = _producers_base_from_entry_url(args.entry_url)
        # Resolve the producer identity: prefer the claim's own 'producer'
        # field, falling back to the producer named in the anchored registry
        # entry (claim bodies are not required to carry a top-level producer).
        producer_id = None
        if isinstance(claim, dict):
            producer_id = claim.get("producer")
        if not producer_id:
            producer_id = entry.get("producer")
        if not producer_id:
            _die(
                "cannot determine producer for signature verification; "
                "no 'producer' field in claim or registry entry "
                "(pass --no-verify-signature to skip, at your own risk)",
                code=1,
            )
        if not is_valid_producer_id(producer_id):
            _die(f"invalid producer id {producer_id!r}", code=1)

        claim_producer = claim.get("producer")
        entry_producer = entry.get("producer")
        if claim_producer and entry_producer and claim_producer != entry_producer:
            _die(
                "claim producer does not match the producer named by the registry entry",
                code=1,
            )

        if producers_url:
            with tempfile.TemporaryDirectory() as tmp:
                key_source = _fetch_producer_key(producers_url, producer_id, Path(tmp))
                sig_result, reason = verify_claim_against_registry(
                    claim, producer_id, Path(tmp)
                )
        else:
            producers_dir = (
                Path(args.producers_dir) if args.producers_dir else Path("producers")
            )
            sig_result, reason = verify_claim_against_registry(
                claim, producer_id, producers_dir
            )
        if not sig_result:
            if args.as_json:
                # One document only. Falling through to _output() printed a
                # second JSON object, so `json.load` on stdout failed with
                # "Extra data" exactly when the signature did not verify.
                print(
                    json.dumps(
                        {
                            "verified": False,
                            "signature_valid": False,
                            "error": reason,
                        }
                    )
                )
                return 1
            _die(reason, code=1)

    _output(ok, entry, sig_result, args.as_json, canonicalization_id,
            key_source=key_source, leaf_subject=leaf_subject if ok else "unknown")
    return 0 if ok else 1


def _read_entries(names: list[str]) -> list[dict]:
    """Load registry entries from one or more .ndjson files, in order."""
    entries: list[dict] = []
    for name in names:
        path = Path(name)
        try:
            raw = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            _die(f"cannot read {path}: {exc}")
        for lineno, line in enumerate(raw.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                entry = loads_unique(line)
            except (ValueError, RecursionError) as exc:
                _die(f"{path}:{lineno}: invalid JSON: {exc}")
            if not isinstance(entry, dict):
                _die(f"{path}:{lineno}: entry is not a JSON object")
            entries.append(entry)
    return entries


def _main_chain(argv: list[str]) -> int:
    """Verify the checkpoint chain, and the entries stored under it."""
    p = argparse.ArgumentParser(
        prog="trace-verify chain",
        description=(
            "Verify a TRACE registry checkpoint chain. Two independent checks "
            "run: that each checkpoint carries a genuine MMR consistency proof "
            "back to the one before it, and that rebuilding the MMR from the "
            "raw entries reproduces what each checkpoint claims. The second is "
            "the one that catches a quiet edit to an already-anchored entry."
        ),
    )
    p.add_argument("entries", nargs="+", metavar="ENTRY",
                   help="registry .ndjson file(s), in registry order")
    p.add_argument("--json", action="store_true", dest="as_json",
                   help="emit a machine-readable JSON result instead of plain text")
    p.add_argument("--registry-key", metavar="HEX",
                   help="independently accepted raw Ed25519 registry key, hex")
    args = p.parse_args(argv)

    registry_key = None
    if args.registry_key is not None:
        if (
            not isinstance(args.registry_key, str)
            or len(args.registry_key) != 64
            or any(c not in "0123456789abcdef" for c in args.registry_key)
        ):
            p.error("--registry-key must be a 64-character lowercase hex Ed25519 public key")
        registry_key = args.registry_key

    from trace_verify._checkpoint import (
        CheckpointRecord,
        verify_chain_against_entries,
        verify_checkpoint_chain,
    )

    entries = _read_entries(args.entries)
    checkpointed = [e for e in entries if isinstance(e.get("mmr_checkpoint"), dict)]
    if not checkpointed:
        if args.as_json:
            print(json.dumps({"verified": False, "checkpoints": 0, "errors": [],
                              "reason": "no_checkpoints"}))
        else:
            print("NOT VERIFIED: no entries with mmr_checkpoint found; nothing to verify")
        return 1

    try:
        checkpoints = [CheckpointRecord.from_dict(e["mmr_checkpoint"]) for e in checkpointed]
    except ValueError as exc:
        # A malformed checkpoint is a chain that does not verify, reported
        # like any other break rather than as a KeyError traceback.
        checkpoints = []
        errors = [f"malformed mmr_checkpoint: {exc}"]
    else:
        _, chain_errors = verify_checkpoint_chain(checkpoints)
        if registry_key is not None:
            for index, checkpoint in enumerate(checkpoints):
                if checkpoint.key_id != registry_key:
                    chain_errors.append(
                        f"checkpoint {index}: key_id {checkpoint.key_id!r} "
                        f"does not match pinned registry key {registry_key!r}"
                    )
        errors = chain_errors + verify_chain_against_entries(entries)

    if args.as_json:
        result: dict = {
            "verified": not errors,
            "checkpoints": len(checkpointed),
            "errors": errors,
        }
        if not errors:
            result["key_id"] = checkpoints[-1].key_id
            result["mmr_size"] = checkpoints[-1].mmr_size
            result["root"] = checkpoints[-1].root
        print(json.dumps(result))
        return 0 if not errors else 1

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        print(
            f"FAIL: {len(errors)} problem(s) found across "
            f"{len(checkpointed)} checkpoint(s)"
        )
        return 1
    print(
        f"OK: {len(checkpointed)} checkpoint(s) verified, chain-consistent and "
        f"matching the raw entries (mmr_size {checkpoints[-1].mmr_size}, "
        f"root {checkpoints[-1].root}, key_id {checkpoints[-1].key_id})"
    )
    return 0


def _main_receipt(argv: list[str]) -> int:
    """Verify an external witness's COSE receipt offline against pinned keys."""
    p = argparse.ArgumentParser(
        prog="trace-verify receipt",
        description=(
            "Verify a TRACE checkpoint receipt from an external witness, "
            "offline, against keys you supply. Both keys are required "
            "arguments and neither is ever fetched: a receipt verified under a "
            "key the receipt itself named would prove nothing about who signed "
            "it."
        ),
    )
    p.add_argument("--checkpoint", required=True, metavar="FILE",
                   help="the signed checkpoint JSON that was submitted")
    p.add_argument("--response", required=True, metavar="FILE",
                   help="the witness response JSON carrying receipt_b64")
    p.add_argument("--registry-key", required=True, metavar="HEX",
                   help="independently accepted raw Ed25519 registry key, hex")
    p.add_argument("--witness-key", required=True, metavar="HEX",
                   help="independently accepted raw Ed25519 witness key, hex")
    p.add_argument("--expected-log-id", required=True, metavar="ID",
                   help="the log id the checkpoint must name, e.g. trace-registry/v1")
    p.add_argument("--expected-witness-issuer", metavar="ISS",
                   help="independently accepted issuer (required when receipt carries iss)")
    args = p.parse_args(argv)

    try:
        import cbor2  # noqa: F401
        import scitt_cose  # noqa: F401
    except ImportError as exc:
        _die(
            f"the witness extra is not installed ({exc}). "
            'Install it with: pip install "trace-verify[witness]"'
        )

    from trace_verify import _witness

    try:
        result = _witness.verify(
            _witness.load_json(args.checkpoint),
            _witness.load_json(args.response),
            registry_key=args.registry_key,
            witness_key=args.witness_key,
            expected_log_id=args.expected_log_id,
            expected_witness_issuer=args.expected_witness_issuer,
        )
    except Exception as exc:  # noqa: BLE001 - reported to the caller, not swallowed
        result = {"verified": False, "error": f"{type(exc).__name__}: {exc}"}
    print(json.dumps(result, indent=2))
    return 0 if result["verified"] else 1


_SUBCOMMANDS = {"chain": _main_chain, "receipt": _main_receipt}


def main(argv: list[str] | None = None) -> int:
    """Dispatch to a subcommand, or run the inclusion check.

    An unrecognised first token is not an error here. It falls through to the
    inclusion parser, which is what keeps every 0.3.x invocation working and
    what reports the argument error in the vocabulary the caller used.
    """
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in _SUBCOMMANDS:
        return _SUBCOMMANDS[argv[0]](argv[1:])
    return _main_inclusion(argv)


if __name__ == "__main__":
    sys.exit(main())
