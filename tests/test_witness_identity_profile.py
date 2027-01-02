"""Issue #190: pinned witness-provided sample and locally re-signed twins.

The sample is from the reporter's local test witness, not a live service.
Synthetic twins keep the sample's checkpoint and inclusion proof, but use
throwaway Ed25519 keys. Every altered signed field is signed again so a
signature failure cannot mask an omitted profile check.
"""
import base64
import copy
import hashlib
import io
import json
import socket
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from trace_verify._witness import verify
from trace_verify.__main__ import _main_receipt

SAMPLE = Path(__file__).parent / 'fixtures/witness-190/sample.json'
NOW = 1798420760  # signed iat in the issue's synthetic sample


class WitnessIdentityProfileTests(unittest.TestCase):
    def setUp(self):
        data = json.loads(SAMPLE.read_text(encoding='utf-8'))
        self.cp, self.response = data['checkpoint'], data['response']
        self.args = {name: data[name] for name in (
            'registry_key', 'witness_key', 'expected_log_id', 'expected_witness_issuer')}
        self.args['now'] = lambda: NOW
        self.envelope = cbor2.loads(base64.b64decode(self.response['receipt_b64'])).value
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes_raw().hex()
        self.headers = cbor2.loads(self.envelope[0])
        self.headers[4] = hashlib.sha256(bytes.fromhex(self.public)).hexdigest()[:16].encode('ascii')
        # A one-leaf RFC9162 tree: leaf hash is SHA256(0x00 || entry hash).
        self.root = hashlib.sha256(b'\x00' + bytes.fromhex(self.response['entry_hash'])).digest()

    def check(self, response=None, **overrides):
        return verify(self.cp, self.response if response is None else response,
                      **(self.args | overrides))

    def twin(self, headers=None, *, protected=None, key=None, response=None, **overrides):
        if protected is None:
            protected = cbor2.dumps(self.headers if headers is None else headers)
        key = self.key if key is None else key
        signature = key.sign(cbor2.dumps(['Signature1', protected, b'', self.root]))
        receipt = cbor2.dumps(cbor2.CBORTag(18, [protected, self.envelope[1], None, signature]))
        response = copy.deepcopy(self.response if response is None else response)
        response['receipt_b64'] = base64.b64encode(receipt).decode('ascii')
        return self.check(response, **({'witness_key': self.public} | overrides))

    def assert_refused(self, result, message):
        self.assertFalse(result['verified'], result)
        self.assertIn(message, result['error'])

    def test_reported_sample_and_re_signed_twin(self):
        with patch.object(socket, 'socket', side_effect=AssertionError('network forbidden')):
            for result in (self.check(), self.twin()):
                self.assertTrue(result['verified'], result)
                self.assertEqual(result['signed_grade'], 'observed-only')
                self.assertTrue(result['limits']['grade_cryptographically_bound'])
                self.assertTrue(result['limits']['witness_time_established'])
                self.assertFalse(result['limits']['registry_continuity_established'])
                self.assertFalse(result['limits']['full_checkpoint_envelope_witnessed'])

    def test_issuer_policy_is_independent_and_exact(self):
        for issuer in (None, '', 'did:web:other.example', b'did:web:witness.local.example'):
            with self.subTest(issuer=issuer):
                self.assertFalse(self.check(expected_witness_issuer=issuer)['verified'])
        for issuer in ('did:web:other.example', self.headers[15][1].upper(), b'issuer', ''):
            h = copy.deepcopy(self.headers)
            h[15][1] = issuer
            self.assert_refused(self.twin(h), 'receipt iss')

    def test_kid_is_ascii_lowercase_hex_of_configured_key(self):
        good = self.headers[4]
        for kid in (good.decode(), bytes.fromhex(good.decode()), good.upper(), b'0' * 16,
                    good + b'0', None):
            with self.subTest(kid=kid):
                h = self.headers.copy()
                h[4] = kid
                self.assert_refused(self.twin(h), 'receipt kid')
        # Rotating the verifier pin cannot authenticate a receipt under the old key.
        self.assertFalse(self.check(witness_key=self.public)['verified'])

    def test_subject_is_exact_entry_hash_not_signing_digest(self):
        for sub in ('0' * 64, self.response['entry_hash'].upper(),
                    bytes.fromhex(self.response['entry_hash']), 'c9068f4e2b1b82089f6c081618da06e06f87a7e52ea03ecc68198a5ab5e5cc53', None):
            with self.subTest(sub=sub):
                h = copy.deepcopy(self.headers)
                h[15][2] = sub
                self.assert_refused(self.twin(h), 'receipt sub')

    def test_minus19_requires_all_identity_fields_and_iat(self):
        for label in (4, 15):
            h = copy.deepcopy(self.headers)
            del h[label]
            self.assertFalse(self.twin(h)['verified'])
        for claim in (1, 2, 6):
            h = copy.deepcopy(self.headers)
            del h[15][claim]
            self.assertFalse(self.twin(h)['verified'])

    def test_legacy_minus8_without_and_with_identity_fields(self):
        self.assertTrue(self.twin({1: -8, 395: 1}, expected_witness_issuer=None)['verified'])
        h = copy.deepcopy(self.headers)
        h[1] = -8
        self.assertTrue(self.twin(h)['verified'])
        self.assertFalse(self.twin(h, expected_witness_issuer=None)['verified'])
        h[15][2] = '0' * 64
        self.assert_refused(self.twin(h), 'receipt sub')

    def test_other_headers_claims_algorithms_and_wrong_types_refused(self):
        for label, value in ((-65538, 'continuity'), (33, b'key'), (1, -7), (1, -19.0), (395, True)):
            with self.subTest(label=label, value=value):
                h = copy.deepcopy(self.headers)
                h[label] = value
                self.assertFalse(self.twin(h)['verified'])
        h = copy.deepcopy(self.headers)
        h[15][7] = b'unreviewed'
        self.assert_refused(self.twin(h), 'unreviewed CWT claims')

    def test_duplicate_and_nonminimal_signed_headers_are_refused(self):
        # Build a signed map with duplicate kid, and one with an overlong map
        # length. Both have the same logical values as the accepting twin.
        pairs = b''.join(cbor2.dumps(k) + cbor2.dumps(v) for k, v in self.headers.items())
        duplicate = bytes([0xa0 + len(self.headers) + 1]) + pairs + cbor2.dumps(4) + cbor2.dumps(self.headers[4])
        overlong = bytes([0xb8, len(self.headers)]) + pairs
        claims = self.headers[15]
        claim_pairs = b''.join(cbor2.dumps(k) + cbor2.dumps(v) for k, v in claims.items())
        duplicate_claims = bytes([0xa0 + len(claims) + 1]) + claim_pairs + cbor2.dumps(1) + cbor2.dumps(claims[1])
        nested = bytes([0xa0 + len(self.headers)]) + b''.join(
            cbor2.dumps(k) + (duplicate_claims if k == 15 else cbor2.dumps(v))
            for k, v in self.headers.items())
        for raw in (duplicate, overlong, nested):
            self.assertFalse(self.twin(protected=raw)['verified'])

    def test_same_receipt_wrong_grade_is_not_bound(self):
        response = dict(self.response, grade='mmr-verified')
        result = self.check(response)
        self.assertTrue(result['verified'], result)
        self.assertEqual(result['signed_grade'], 'observed-only')
        self.assertFalse(result['limits']['grade_cryptographically_bound'])

    def test_signature_inclusion_coordinates_and_time_checks_retained(self):
        self.assertFalse(self.twin(key=Ed25519PrivateKey.generate())['verified'])
        self.assertFalse(self.check(dict(self.response, leaf_index=1))['verified'])
        self.assertFalse(self.check(dict(self.response, entry_hash='0' * 64))['verified'])
        self.assertFalse(self.check(now=lambda: NOW - 301)['verified'])
        self.assertFalse(self.check(expected_log_id='another-log')['verified'])

    def test_packaged_cli_requires_issuer_for_new_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            cp, resp = Path(temp) / 'cp.json', Path(temp) / 'response.json'
            cp.write_text(json.dumps(self.cp))
            resp.write_text(json.dumps(self.response))
            argv = ['--checkpoint', str(cp), '--response', str(resp),
                    '--registry-key', self.args['registry_key'], '--witness-key', self.args['witness_key'],
                    '--expected-log-id', self.args['expected_log_id']]
            for supplied, expected in (([], 1), (['--expected-witness-issuer', 'wrong'], 1),
                                       (['--expected-witness-issuer', self.args['expected_witness_issuer']], 0)):
                with self.subTest(supplied=supplied), redirect_stdout(io.StringIO()) as buf:
                    self.assertEqual(_main_receipt(argv + supplied), expected)
                    self.assertEqual(json.loads(buf.getvalue())['verified'], expected == 0)
