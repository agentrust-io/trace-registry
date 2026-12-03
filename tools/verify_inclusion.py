#!/usr/bin/env python3
"""Verify that a signed TRACE claim is included in a registry entry.

Standalone verifier for the format in docs/anchor-format.md. It recomputes the
claim's leaf hash and replays the inclusion proof's audit path using the
RFC 9162 inclusion-proof algorithm, then compares the result against the
merkle_root committed in the registry entry.

Deliberately self-contained (no import from anchor.py) so a third party can
audit or reimplement it in isolation. Standard library only.

Usage:
    python tools/verify_inclusion.py --claim CLAIM.json --proof PROOF.json \
        --entry ENTRY_OR_DAYFILE.ndjson [--batch-id ID]

--entry may be a single-entry JSON file or a registry day file (.ndjson); when
the file has more than one line, --batch-id selects the entry.

The registry entry's `canonicalization_id` field (docs/anchor-format.md
section 0) selects which anchor-leaf construction to recompute the claim's
leaf hash under. Entries anchored before this field existed carry none; the
vintage rule (VINTAGE_CANONICALIZATION below) infers `sorted-key` for those,
since that was the only construction that existed at the time -- it does not
infer `as-transmitted`, which is never assumed.

Exit status: 0 if the claim is proven included, 1 otherwise.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

# CPB anchor-leaf canonicalization constructions this tool supports, each
# selectable by the registry entry's declared `canonicalization_id`. Both are
# first-class and permanently valid -- neither is a compatibility-only
# fallback for the other. Duplicated from anchor.py deliberately (module
# docstring above): this verifier must be auditable in isolation.
CANONICALIZATION_SORTED_KEY = "sorted-key"
CANONICALIZATION_AS_TRANSMITTED = "as-transmitted"
ANCHOR_LEAF_CANONICALIZATIONS = frozenset(
    {CANONICALIZATION_SORTED_KEY, CANONICALIZATION_AS_TRANSMITTED}
)
# Content-digest (signing) layer algorithms -- real CPB constructions, but
# never valid as an anchor-leaf canonicalization_id.
CONTENT_DIGEST_CANONICALIZATIONS = frozenset({"jcs"})
# Vintage rule: entries anchored before canonicalization_id existed carry no
# such field. They were all built under sorted-key -- absence infers that
# token, never as-transmitted. See docs/anchor-format.md section 0.
VINTAGE_CANONICALIZATION = CANONICALIZATION_SORTED_KEY


class UnknownCanonicalizationError(ValueError):
    """canonicalization_id does not name any registered CPB construction."""


class MismatchedCanonicalizationLayerError(ValueError):
    """canonicalization_id names a real CPB construction, but one that
    belongs to the content-digest (signing) layer, not the anchor-leaf
    layer -- the #111 trap this closes by declaration. See
    docs/anchor-format.md section 0."""


def claim_leaf_subject(claim: dict) -> str:
    """Classify retained bytes; never select or retry a different object."""
    if not isinstance(claim, dict):
        raise ValueError("retained leaf subject is not a JSON object")
    trace = claim.get("trace")
    envelope = set(claim) == {"producer", "trace", "signature"} and (
        isinstance(trace, str) or (isinstance(trace, dict) and "signature" in trace)
    )
    return "envelope" if envelope else "record"


def resolve_leaf_subject(entry: dict, retained_claim: dict | None = None) -> str:
    """Resolve a batch marker or retained subject; missing evidence is unknown.

    Callers must independently verify inclusion of the retained bytes before
    treating their shape as evidence about an unmarked entry.
    """
    if "leaf_subject" in entry:
        subject = entry["leaf_subject"]
        if not isinstance(subject, str) or subject not in {"envelope", "record"}:
            raise ValueError("leaf_subject must be envelope or record")
        if entry.get("entry_type", "batch") != "batch":
            raise ValueError("leaf_subject applies only to batch entries")
        if retained_claim is not None and claim_leaf_subject(retained_claim) != subject:
            raise ValueError("retained claim does not match entry leaf_subject")
        return subject
    return "unknown" if retained_claim is None else claim_leaf_subject(retained_claim)


def canonical_claim_bytes(
    claim: dict,
    *,
    canonicalization_id: str = VINTAGE_CANONICALIZATION,
    raw_bytes: bytes | None = None,
) -> bytes:
    """Anchor-leaf preimage bytes for *claim* under *canonicalization_id*
    (docs/anchor-format.md section 0).

    Additive, not breaking: ``canonical_claim_bytes(claim)`` -- every
    existing call site -- returns byte-for-byte what it always has (the
    ``sorted-key`` construction). ``canonicalization_id`` and ``raw_bytes``
    are new, keyword-only, and opt-in.
    """
    if not isinstance(canonicalization_id, str):
        raise UnknownCanonicalizationError(
            "canonicalization_id must be a string, got "
            f"{type(canonicalization_id).__name__}"
        )
    if canonicalization_id in CONTENT_DIGEST_CANONICALIZATIONS:
        raise MismatchedCanonicalizationLayerError(
            f"canonicalization_id {canonicalization_id!r} is a content-digest "
            "(signing) layer algorithm, not a registered anchor-leaf "
            f"construction. The anchor leaf accepts: "
            f"{sorted(ANCHOR_LEAF_CANONICALIZATIONS)}. See "
            "docs/anchor-format.md section 0."
        )
    if canonicalization_id == CANONICALIZATION_AS_TRANSMITTED:
        if raw_bytes is None:
            raise ValueError(
                "canonicalization_id='as-transmitted' requires raw_bytes "
                "(the producer's exact signed bytes) -- there is nothing to "
                "re-serialize at this layer, by design"
            )
        # Contract: as-transmitted returns raw_bytes verbatim without
        # re-serialization or sorted-key profile walking.
        return raw_bytes
    if canonicalization_id == CANONICALIZATION_SORTED_KEY:
        if not isinstance(claim, dict):
            raise ValueError("claim must be a JSON object")
        violation = anchor_profile_violation(claim)
        if violation is not None:
            raise ValueError(violation)
        try:
            return json.dumps(
                claim, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode("ascii")
        except (RecursionError, TypeError) as exc:
            raise ValueError(f"cannot canonicalize claim: {exc}") from exc
    raise UnknownCanonicalizationError(
        f"unknown canonicalization_id {canonicalization_id!r}; registered "
        f"anchor-leaf constructions: {sorted(ANCHOR_LEAF_CANONICALIZATIONS)}"
    )


SAFE_INTEGER_MAX = 2**53 - 1


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def loads_unique(raw: bytes | str) -> Any:
    """``json.loads`` that refuses duplicate member names and non-finite numbers.

    Raises ValueError on a duplicate, a non-finite constant (``NaN``,
    ``Infinity``) or a number that overflows to infinity (``1e999``).
    """
    def _unique(pairs: list[tuple[str, object]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON member name {key!r}")
            result[key] = value
        return result

    def _no_nonfinite(token: str) -> object:
        raise ValueError(f"non-finite JSON constant is not allowed: {token}")

    def _finite_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise ValueError(f"non-finite JSON number is not allowed: {token}")
        return value

    return json.loads(
        raw,
        object_pairs_hook=_unique,
        parse_constant=_no_nonfinite,
        parse_float=_finite_float,
    )


def anchor_profile_violation(claim: object) -> str | None:
    """Return why *claim* is outside the registry-anchor-v1 section 1 claim
    profile, or None when it is inside it.
    """
    if not isinstance(claim, dict):
        return "claim is not a JSON object"
    active: set[int] = set()
    stack: list[tuple[object, str, bool]] = [(claim, "$", False)]
    while stack:
        value, where, exiting = stack.pop()
        if exiting:
            active.discard(id(value))
            continue
        if value is None or isinstance(value, bool):
            continue
        if isinstance(value, str):
            if _has_surrogate(value):
                return (
                    f"unpaired UTF-16 surrogate in string at {where} "
                    "(registry-anchor-v1 section 1)"
                )
            continue
        if isinstance(value, int):
            if not -SAFE_INTEGER_MAX <= value <= SAFE_INTEGER_MAX:
                return (
                    f"integer at {where} is outside the safe-integer range "
                    f"-{SAFE_INTEGER_MAX}..{SAFE_INTEGER_MAX} "
                    "(registry-anchor-v1 section 1)"
                )
        elif isinstance(value, float):
            return (
                f"non-integer number at {where}; the anchor claim profile "
                "admits integers only (registry-anchor-v1 section 1)"
            )
        elif isinstance(value, dict):
            obj_id = id(value)
            if obj_id in active:
                return f"circular reference at {where}"
            active.add(obj_id)
            stack.append((value, where, True))
            for k, v in value.items():
                if not isinstance(k, str):
                    return f"non-string object key {type(k).__name__} at {where}"
                if _has_surrogate(k):
                    return (
                        f"unpaired UTF-16 surrogate in object key at {where}.{k!r} "
                        "(registry-anchor-v1 section 1)"
                    )
                stack.append((v, f"{where}.{k}", False))
        elif isinstance(value, (list, tuple)):
            obj_id = id(value)
            if obj_id in active:
                return f"circular reference at {where}"
            active.add(obj_id)
            stack.append((value, where, True))
            stack.extend((v, f"{where}[{i}]", False) for i, v in enumerate(value))
        else:
            return f"unsupported value type {type(value).__name__} at {where}"
    return None


def _decode_hash(value: object) -> bytes:
    """Decode a 'sha256:<64 lowercase hex>' string to 32 raw bytes."""
    if not isinstance(value, str) or not _HASH_RE.match(value):
        raise ValueError(f"malformed hash value: {value!r}")
    return bytes.fromhex(value.split(":", 1)[1])


def verify_inclusion(
    claim: dict, leaf_index: int, audit_path: list[bytes],
    leaf_count: int, merkle_root: bytes,
    *,
    canonicalization_id: str = VINTAGE_CANONICALIZATION,
    raw_bytes: bytes | None = None,
) -> bool:
    """Return True iff the claim's leaf is proven included under merkle_root.

    Implements the RFC 9162 section 2.1.3.2 inclusion-proof verification over
    an RFC 6962 tree (docs/anchor-format.md section 5).

    Additive, not breaking: the original five positional parameters are
    unchanged in name, order, and default behavior. ``canonicalization_id``
    and ``raw_bytes`` are new, keyword-only, and opt-in.

    Raises UnknownCanonicalizationError / MismatchedCanonicalizationLayerError
    (both ValueError subclasses) instead of returning False when
    *canonicalization_id* itself is invalid -- a construction mismatch is a
    distinct, named failure from "the proof does not verify".
    """
    if not isinstance(leaf_index, int) or isinstance(leaf_index, bool):
        return False
    if not isinstance(leaf_count, int) or isinstance(leaf_count, bool):
        return False
    if leaf_index < 0 or leaf_count < 1 or leaf_index >= leaf_count or leaf_count > 2**53 - 1:
        return False

    r = hashlib.sha256(
        LEAF_PREFIX
        + canonical_claim_bytes(
            claim, canonicalization_id=canonicalization_id, raw_bytes=raw_bytes
        )
    ).digest()
    fn = leaf_index
    sn = leaf_count - 1

    for p in audit_path:
        if sn == 0:
            return False  # path longer than the tree height
        if fn & 1 or fn == sn:
            r = hashlib.sha256(NODE_PREFIX + p + r).digest()
            if not fn & 1:
                # Right edge of the tree: skip levels where the ancestor
                # was promoted without a sibling.
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = hashlib.sha256(NODE_PREFIX + r + p).digest()
        fn >>= 1
        sn >>= 1

    return sn == 0 and r == merkle_root


def _load_json(path: Path) -> object:
    try:
        return loads_unique(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise SystemExit(f"error: cannot read {path}: {exc}")


def _load_entry(path: Path, batch_id: str | None) -> dict:
    """Load a registry entry from a single-entry file or an ndjson day file."""
    try:
        lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    except (OSError, UnicodeDecodeError) as exc:
        raise SystemExit(f"error: cannot read {path}: {exc}")
    entries = []
    for ln in lines:
        try:
            entries.append(loads_unique(ln))
        except (ValueError, RecursionError) as exc:
            raise SystemExit(f"error: invalid JSON line in {path}: {exc}")
    if batch_id is not None:
        entries = [e for e in entries if isinstance(e, dict) and e.get("batch_id") == batch_id]
        if not entries:
            raise SystemExit(f"error: no entry with batch_id {batch_id!r} in {path}")
    if len(entries) != 1:
        raise SystemExit(
            f"error: {path} contains {len(entries)} entries; use --batch-id to select one"
        )
    if not isinstance(entries[0], dict):
        raise SystemExit(f"error: entry in {path} is not a JSON object")
    return entries[0]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a TRACE claim inclusion proof against a registry entry."
    )
    parser.add_argument("--claim", required=True, help="signed claim JSON file")
    parser.add_argument("--proof", required=True,
                        help='inclusion proof file: {"leaf_index": int, "audit_path": [...]}')
    parser.add_argument("--entry", required=True,
                        help="registry entry file (single JSON object or .ndjson day file)")
    parser.add_argument("--batch-id", default=None,
                        help="select the entry with this batch_id from a multi-line day file")
    args = parser.parse_args(argv)

    try:
        claim_raw = Path(args.claim).read_bytes()
        claim = loads_unique(claim_raw)
    except (OSError, ValueError, RecursionError) as exc:
        raise SystemExit(f"error: cannot read {args.claim}: {exc}")
    proof = _load_json(Path(args.proof))
    entry = _load_entry(Path(args.entry), args.batch_id)

    try:
        if not isinstance(claim, dict):
            raise ValueError("claim is not a JSON object")
        if not isinstance(proof, dict):
            raise ValueError("proof is not a JSON object")
        leaf_subject = resolve_leaf_subject(entry, claim)
        raw_path = proof.get("audit_path")
        if not isinstance(raw_path, list):
            raise ValueError("proof.audit_path must be a list")
        audit_path = [_decode_hash(h) for h in raw_path]
        merkle_root = _decode_hash(entry.get("merkle_root"))
        canonicalization_id = entry.get("canonicalization_id", VINTAGE_CANONICALIZATION)
        ok = verify_inclusion(
            claim,
            proof.get("leaf_index"),
            audit_path,
            entry.get("leaf_count"),
            merkle_root,
            canonicalization_id=canonicalization_id,
            raw_bytes=claim_raw,
        )
    except ValueError as exc:
        print(f"FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    if ok:
        print(
            f"OK: claim is included in batch {entry.get('batch_id')!r} "
            f"(root {entry.get('merkle_root')}, ts {entry.get('ts')}, "
            f"canonicalization_id {canonicalization_id!r}, leaf_subject {leaf_subject!r})"
        )
        return 0
    print("FAIL: inclusion proof does not verify against the registry entry",
          file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
