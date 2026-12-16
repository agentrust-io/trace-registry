"""Core TRACE inclusion-proof verification algorithm.

Implements the RFC 6962 Merkle tree and RFC 9162 inclusion-proof check
as specified in docs/anchor-format.md. Standard library only.

This module is the single source of truth for the algorithm. The standalone
script tools/verify_inclusion.py in the repository is an auditable copy of
this same logic kept in sync for third parties who want to inspect or
reimplement it without installing the package.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

ANCHOR_FORMAT_VERSION = 1

# CPB anchor-leaf canonicalization constructions this package supports, each
# selectable by the registry entry's declared `canonicalization_id`
# (docs/anchor-format.md section 0). Both are first-class and permanently
# valid -- neither is a fallback for the other.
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
# token, never as-transmitted.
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
    canonicalization_id: str = CANONICALIZATION_SORTED_KEY,
    raw_bytes: bytes | None = None,
) -> bytes:
    """Anchor-leaf preimage bytes for *claim* under *canonicalization_id*
    (docs/anchor-format.md section 0).

    Additive, not breaking: ``canonical_claim_bytes(claim)`` -- every
    existing call site -- returns byte-for-byte what it always has (the
    ``sorted-key`` construction). ``canonicalization_id`` and ``raw_bytes``
    are new, keyword-only, and opt-in.

    Pass ``canonicalization_id="as-transmitted"`` and the producer's exact
    signed bytes as ``raw_bytes`` to commit to those bytes with no
    re-serialization. Passing ``as-transmitted`` without ``raw_bytes`` is a
    caller error (raises ``ValueError``), not a silent fallback.
    """
    if not isinstance(canonicalization_id, str):
        # The id is read from a registry entry. A JSON array or object there
        # is unhashable and used to raise TypeError from the set lookup below.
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
        # re-serialization or sorted-key profile walking (intake tools validate
        # the claim profile at ingestion time).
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

    Plain ``json.loads`` keeps the last value for a repeated name, so a claim
    carrying ``"hash"`` twice was signature-checked over one value while its
    transmitted bytes also carried the other, and a first-wins parser reads
    the one the signature never covered. It also turns ``1e999`` into
    ``inf``. Raises ValueError on a duplicate, a non-finite constant
    (``NaN``, ``Infinity``) or a number that overflows to infinity.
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

    Section 1: a claim is a JSON object of strings, integers, booleans,
    nulls, arrays and objects. Non-integer numbers and integers outside
    -(2^53-1)..2^53-1 are excluded, because implementations of the sorted-key
    construction in different languages serialize them differently. Unpaired
    UTF-16 surrogates (U+D800..U+DFFF) are not Unicode scalar values and are
    likewise excluded. The walk is iterative so a deeply nested claim cannot
    raise RecursionError here.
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


def decode_hash(value: object) -> bytes:
    """Decode a 'sha256:<64 lowercase hex>' string to 32 raw bytes."""
    if not isinstance(value, str) or not _HASH_RE.match(value):
        raise ValueError(f"malformed hash value: {value!r}")
    return bytes.fromhex(value.split(":", 1)[1])


def verify_inclusion(
    claim: dict,
    leaf_index: int,
    audit_path: list[bytes],
    leaf_count: int,
    merkle_root: bytes,
    *,
    canonicalization_id: str = CANONICALIZATION_SORTED_KEY,
    raw_bytes: bytes | None = None,
) -> bool:
    """Return True iff the claim's leaf is proven included under merkle_root.

    Implements RFC 9162 s2.1.3.2 over an RFC 6962 tree (anchor-format.md s5).

    Additive, not breaking: the original five positional parameters are
    unchanged in name, order, and default behavior --
    ``verify_inclusion(claim, leaf_index, audit_path, leaf_count,
    merkle_root)`` recomputes the leaf exactly as it always has (the
    ``sorted-key`` construction). ``canonicalization_id`` and ``raw_bytes``
    are new, keyword-only, and opt-in (docs/anchor-format.md section 0).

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
            return False
        if fn & 1 or fn == sn:
            r = hashlib.sha256(NODE_PREFIX + p + r).digest()
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = hashlib.sha256(NODE_PREFIX + r + p).digest()
        fn >>= 1
        sn >>= 1

    return sn == 0 and r == merkle_root
