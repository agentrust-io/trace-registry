"""Proposed interoperability bound from trace-spec#630; no large tree allocation."""
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from trace_verify._verify import canonical_claim_bytes, verify_inclusion

ROOT = Path(__file__).resolve().parents[1]
MAX = 2**53 - 1
spec = importlib.util.spec_from_file_location('standalone_bounds', ROOT / 'tools/verify_inclusion.py')
standalone = importlib.util.module_from_spec(spec)
spec.loader.exec_module(standalone)


def case(count, index=0):
    claim = json.loads((ROOT / 'samples/example-trust-record.json').read_text())
    leaf = hashlib.sha256(b'\x00' + canonical_claim_bytes(claim)).digest()
    sibling = bytes(32)
    if index == 0:
        path = [sibling] * 53
        root = leaf
        for node in path:
            root = hashlib.sha256(b'\x01' + root + node).digest()
    else:
        # Rightmost leaf of a 2**53 + 1-leaf tree needs just its left subtree.
        path = [sibling]
        root = hashlib.sha256(b'\x01' + sibling + leaf).digest()
    entry = {'ts': '2026-06-12T18:00:00Z', 'producer': 'test/1.0.0',
             'batch_id': 'bounds', 'leaf_count': count, 'leaf_subject': 'record',
             'merkle_root': 'sha256:' + root.hex()}
    return claim, path, root, entry


class SafeIntegerBoundsTests(unittest.TestCase):
    def test_library_and_standalone_bounds(self):
        for verifier in (verify_inclusion, standalone.verify_inclusion):
            for count, index, expected in ((MAX, 0, True), (MAX + 1, 0, False),
                                            (MAX + 2, MAX + 1, False)):
                with self.subTest(verifier=verifier.__module__, count=count, index=index):
                    claim, path, root, _ = case(count, index)
                    self.assertEqual(verifier(claim, index, path, count, root), expected)

    def test_registry_schema_bounds(self):
        validator = Draft202012Validator(json.loads(
            (ROOT / 'schema/registry-entry.schema.json').read_text()))
        for count, expected in ((MAX, True), (MAX + 1, False)):
            with self.subTest(count=count):
                self.assertEqual(validator.is_valid(case(count)[3]), expected)

    def test_both_clis_accept_maximum_and_refuse_oversize(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            for count, index, expected in ((MAX, 0, True), (MAX + 1, 0, False),
                                            (MAX + 2, MAX + 1, False)):
                claim, path, _, entry = case(count, index)
                for name, value in [('claim', claim), ('entry', entry),
                                    ('proof', {'leaf_index': index, 'audit_path':
                                               ['sha256:' + p.hex() for p in path]})]:
                    (tmp / name).write_text(json.dumps(value))
                for command in ([sys.executable, '-m', 'trace_verify', '--no-verify-signature'],
                                [sys.executable, str(ROOT / 'tools/verify_inclusion.py')]):
                    with self.subTest(command=command, count=count, index=index):
                        result = subprocess.run(command + ['--claim', str(tmp / 'claim'),
                            '--entry', str(tmp / 'entry'), '--proof', str(tmp / 'proof')],
                            capture_output=True, text=True, cwd=ROOT, timeout=10)
                        self.assertEqual(result.returncode == 0, expected,
                                         result.stdout + result.stderr)

                        if '-m' in command and not expected:
                            self.assertEqual(result.returncode, 1)
                            field = 'proof.leaf_index' if index else 'entry.leaf_count'
                            self.assertIn(field, result.stderr)
