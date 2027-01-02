"""Offline verifier for TRACE JSON checkpoints and stage-1 COSE receipts.

This deliberately does not import the witness service. The receipt math and
COSE verification come from the separately published scitt-cose package.
No network I/O, key discovery, timestamp certification, or continuity claim.

cbor2 and scitt-cose are imported inside verify() rather than at module scope,
so `import trace_verify` keeps working for a reader who only wants inclusion or
chain verification and has not installed the witness extra. Nothing above that
call needs either library.
"""
from __future__ import annotations

import base64
import hashlib
import json
import time
from datetime import datetime
from pathlib import Path

__all__ = ['FIELDS', 'load_json', 'read_protected', 'signing_body',
           'signing_body_digest', 'verify']

FIELDS = ('v', 'kind', 'log_id', 'mmr_size', 'root', 'prev_size',
          'prev_root', 'key_id', 'timestamp')


def load_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate JSON key: ' + key)
            result[key] = value
        return result

    def no_nonfinite(token):
        raise ValueError('non-finite JSON constant: ' + token)

    return json.loads(
        Path(path).read_bytes(),
        object_pairs_hook=unique,
        parse_constant=no_nonfinite,
    )



# The reviewed JSON-checkpoint receipt profile (#190). Legacy -8 is kept
# for issued receipts; -19 (Ed25519) requires the three identity fields.
# Both use the same witness key and RFC 9162 inclusion proof. Unknown signed
# headers/claims remain refused. strict_decode() checks the outer message and
# nested protected header for duplicate/colliding keys and non-minimal encodings
# before read_protected() sees a decoded map.
COSE_KID = 4
CWT_CLAIMS = 15
CWT_ISS = 1
CWT_SUB = 2
CWT_IAT = 6
PRIVATE_GRADE = -65537
ALLOWED_PROTECTED = {1, COSE_KID, 395, CWT_CLAIMS, PRIVATE_GRADE}
ACCEPTED_CWT_CLAIMS = {CWT_ISS, CWT_SUB, CWT_IAT}
# -65537 is provisional, chosen by bilateral agreement with the witness
# operator, not by registration. Its value remains an opaque string.
# A witness cannot register a checkpoint before that checkpoint existed, so
# the checkpoint's own timestamp is a real lower bound on a signed iat rather
# than a heuristic. The upper bound is the verifier's own clock: a witness
# cannot have registered anything later than now, give or take clock skew. A
# late countersign (a witness that joins after the checkpoint) is therefore
# fine however long after the checkpoint it is. 300 s is the skew tolerated
# between the witness's clock and the verifier's.
CLOCK_SKEW_SECONDS = 300


def read_protected(protected, decode, *, checkpoint_epoch, now=time.time,
                   witness_key=None, entry_hash=None, expected_witness_issuer=None):
    """Return (iat, grade) from the protected header, refusing anything else.

    now is a callable returning the verifier's current time in epoch seconds;
    it is injected so a test can fix the clock.
    """
    if not isinstance(protected, (bytes, bytearray)) or not protected:
        raise ValueError('receipt protected header must be a non-empty bstr')
    headers = decode(protected)
    if not isinstance(headers, dict):
        raise ValueError('receipt protected header must decode to a map')
    alg = headers.get(1)
    vds = headers.get(395)
    if type(alg) is not int or alg not in (-8, -19) or type(vds) is not int or vds != 1:
        raise ValueError('unsupported receipt algorithm or verifiable data structure')
    unknown = set(headers) - ALLOWED_PROTECTED
    if unknown:
        raise ValueError('unreviewed signed receipt headers: ' + ', '.join(map(str, sorted(unknown, key=str))))
    if alg == -19 and COSE_KID not in headers:
        raise ValueError('Ed25519 (-19) receipt must carry kid')
    if COSE_KID in headers:
        kid = headers[COSE_KID]
        expected_kid = (hashlib.sha256(bytes.fromhex(witness_key)).hexdigest()[:16].encode('ascii')
                        if witness_key is not None else None)
        if type(kid) is not bytes or kid != expected_kid:
            raise ValueError('receipt kid does not match configured witness key')
    iat = None
    if alg == -19 and CWT_CLAIMS not in headers:
        raise ValueError('Ed25519 (-19) receipt must carry CWT iss and sub')
    if CWT_CLAIMS in headers:
        claims = headers[CWT_CLAIMS]
        if not isinstance(claims, dict):
            raise ValueError('CWT claims header must decode to a map')
        if CWT_IAT not in claims:
            raise ValueError('CWT claims map must carry iat')
        unreviewed = set(claims) - ACCEPTED_CWT_CLAIMS
        if unreviewed:
            raise ValueError('unreviewed CWT claims: ' + ', '.join(map(str, sorted(unreviewed, key=str)))
                             + '; accepted claims are iss, sub and iat, see LIMITATIONS.md')
        if alg == -19 and not {CWT_ISS, CWT_SUB} <= claims.keys():
            raise ValueError('Ed25519 (-19) receipt must carry CWT iss and sub')
        if CWT_ISS in claims:
            issuer = claims[CWT_ISS]
            if type(issuer) is not str or not issuer or issuer != expected_witness_issuer:
                raise ValueError('receipt iss does not match configured witness issuer')
        if CWT_SUB in claims:
            subject = claims[CWT_SUB]
            if type(subject) is not str or entry_hash is None or subject != entry_hash:
                raise ValueError('receipt sub does not match checkpoint entry hash')
        iat = claims[CWT_IAT]
        if type(iat) is not int or iat <= 0:
            raise ValueError('CWT iat must be a positive integer')
        if iat < checkpoint_epoch:
            raise ValueError('CWT iat precedes the checkpoint it registers')
        if iat > now() + CLOCK_SKEW_SECONDS:
            raise ValueError('CWT iat is in the future of the verifier clock')
    grade = None
    if PRIVATE_GRADE in headers:
        grade = headers[PRIVATE_GRADE]
        if not isinstance(grade, str) or not grade:
            raise ValueError('private-use grade label must be a non-empty text string')
    return iat, grade

def signing_body(checkpoint):
    """Return the nine-field signing body the registry signature covers."""
    return {key: checkpoint[key] for key in FIELDS}


def signing_body_digest(body):
    """SHA-256 over sorted-key compact JSON of the signing body."""
    encoded = json.dumps(body, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    return hashlib.sha256(encoded.encode()).digest()


def verify(checkpoint, response, *, registry_key, witness_key, expected_log_id,
           expected_witness_issuer=None, now=time.time):
    """Verify a JSON-checkpoint receipt against independently supplied policy.

    Legacy receipts may omit identity fields. If a signed issuer is present it
    must match the caller's non-empty expected_witness_issuer; -19 requires it.
    No identity, key, clock or trust policy is discovered from the receipt.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    result = {'verified': False, 'checks': {}, 'limits': {
        'witness_time_established': False,
        'grade_cryptographically_bound': False,
        'registry_continuity_established': False,
        'full_checkpoint_envelope_witnessed': False,
    }}
    checks = result['checks']
    try:
        if not isinstance(checkpoint, dict) or not isinstance(response, dict):
            raise ValueError('checkpoint and response must be objects')
        body = signing_body(checkpoint)
        if body['v'] != 1 or type(body['v']) is not int or body['kind'] != 'mmr_checkpoint':
            raise ValueError('unsupported checkpoint version/kind')
        for key in ('mmr_size', 'prev_size'):
            if type(body[key]) is not int:
                raise ValueError(key + ' must be an integer')
        if not 0 <= body['prev_size'] < body['mmr_size']:
            raise ValueError('invalid checkpoint sizes')
        for key in ('root', 'prev_root'):
            value = body[key]
            if key == 'prev_root' and body['prev_size'] == 0 and value == '':
                continue
            if not isinstance(value, str) or len(value) != 64 or any(c not in '0123456789abcdef' for c in value):
                raise ValueError('invalid lowercase hex ' + key)
        if not isinstance(body['timestamp'], str):
            raise ValueError('checkpoint timestamp must have a timezone')
        checkpoint_time = datetime.fromisoformat(body['timestamp'].replace('Z', '+00:00'))
        if checkpoint_time.tzinfo is None:
            raise ValueError('checkpoint timestamp must have a timezone')
        checkpoint_epoch = int(checkpoint_time.timestamp())
        checks['checkpoint_structure'] = True
        if (
            not isinstance(registry_key, str)
            or len(registry_key) != 64
            or any(c not in '0123456789abcdef' for c in registry_key)
        ):
            raise ValueError('invalid lowercase hex registry_key')
        if (
            not isinstance(witness_key, str)
            or len(witness_key) != 64
            or any(c not in '0123456789abcdef' for c in witness_key)
        ):
            raise ValueError('invalid lowercase hex witness_key')
        if expected_witness_issuer is not None and (
            type(expected_witness_issuer) is not str or not expected_witness_issuer
        ):
            raise ValueError('expected_witness_issuer must be a non-empty text string')
        if body['log_id'] != expected_log_id or body['key_id'] != registry_key:
            raise ValueError('checkpoint does not match supplied registry identity policy')
        checks['registry_identity'] = True
        sig_hex = checkpoint.get('signature')
        if (
            not isinstance(sig_hex, str)
            or len(sig_hex) != 128
            or any(c not in '0123456789abcdef' for c in sig_hex)
        ):
            raise ValueError('invalid lowercase hex signature')
        digest = signing_body_digest(body)
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(registry_key)).verify(
            bytes.fromhex(sig_hex), digest.hex().encode('ascii'))
        checks['checkpoint_signature'] = True
        # The JSON route registers the 32-byte signing-body digest as an
        # opaque statement. Its legacy entry_hash is SHA256(those 32 bytes).
        entry_hash = hashlib.sha256(digest).hexdigest()
        if response['entry_hash_scheme'] != 'legacy' or response['entry_hash'] != entry_hash:
            raise ValueError('receipt response is not bound to this checkpoint signing body')
        checks['checkpoint_receipt_binding'] = True
        receipt = base64.b64decode(response['receipt_b64'], validate=True)
        import cbor2
        from scitt_cose.receipt import verify_receipt
        from scitt_cose.cose_sign1 import strict_decode
        # Restrict this adapter to the observed, reviewed stage-1 profile.
        # New algorithms, signed metadata or proof structures need review.
        decoded = strict_decode(receipt)
        envelope = decoded.value if hasattr(decoded, 'tag') and decoded.tag == 18 else None
        if envelope is None or len(envelope) != 4:
            raise ValueError('receipt must be tagged COSE_Sign1')
        protected, unprotected, payload, signature = envelope
        if payload is not None:
            raise ValueError('unsupported receipt protected headers or attached payload')
        signed_iat, signed_grade = read_protected(
            protected, cbor2.loads, checkpoint_epoch=checkpoint_epoch, now=now,
            witness_key=witness_key, entry_hash=entry_hash,
            expected_witness_issuer=expected_witness_issuer,
        )
        if set(unprotected) != {396} or set(unprotected[396]) != {-1} or len(unprotected[396][-1]) != 1:
            raise ValueError('expected exactly one inclusion proof')
        checks['receipt_profile'] = True
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(witness_key))
        verified = verify_receipt(receipt, leaf_entry_hex=entry_hash,
                                  log_public_key_pem=pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        if not verified.ok:
            raise ValueError('receipt signature/inclusion failed: ' + '; '.join(map(str, verified.errors)))
        checks['receipt_signature_and_inclusion'] = True
        for key in ('leaf_index', 'tree_size'):
            if type(response[key]) is not int or response[key] != getattr(verified, key):
                raise ValueError('response ' + key + ' disagrees with verified proof')
        checks['response_coordinates'] = True
        result.update(verified=True, checkpoint_signing_digest=digest.hex(), entry_hash=entry_hash,
                      root=verified.root, leaf_index=verified.leaf_index, tree_size=verified.tree_size,
                      reported_grade=response.get('grade'), signed_iat=signed_iat,
                      signed_grade=signed_grade, witness_key=witness_key)
        # A signed iat is a witness clock inside the covered bytes. A signed
        # grade counts only when it is the grade the response reports: a
        # private-use label agreeing with untrusted metadata is what binds it.
        result['limits']['witness_time_established'] = signed_iat is not None
        result['limits']['grade_cryptographically_bound'] = (
            signed_grade is not None and signed_grade == response.get('grade'))
    except Exception as exc:
        result['error'] = type(exc).__name__ + ': ' + str(exc)
    return result


