# Known Limitations

What the TRACE Registry does **not** do, and where its guarantees end. Honest scope boundaries
prevent misplaced trust.

## What an anchor does not prove

**An anchor says nothing about the claim's contents.**
Anchoring proves that a signed Trust Record existed in a particular form and was committed to this
log at a particular time. It does not establish that the agent behaved correctly, that the policy
it ran under was a good policy, that the measurement was meaningful, or that the producer's
description of its own runtime was accurate. A record of a bad run anchors exactly as cleanly as a
record of a good one.

**An inclusion proof proves membership, not correctness.**
`verify_inclusion` establishes that a specific claim was one of the leaves in a specific batch
under a specific Merkle root. That is the whole of what it establishes.

**Absence is not evidence.**
The anchoring job runs on a schedule and a run with nothing to anchor is a no-op that leaves no
entry. A gap in the log therefore means no claims were submitted, or that the pipeline did not
run, and the log itself does not distinguish the two.

## Where the tamper-evidence actually comes from

**Git history only protects observers who were already watching.**
The tamper-evidence argument is that rewriting a published entry diverges the commit hashes that
auditors and mirrors have already observed. That protects anyone holding an earlier view. It does
**not** protect a reader arriving for the first time today: with no prior observation of their own
and no independent copy to compare against, they cannot detect a rewrite that happened before they
arrived. They are trusting the operator.

**The operator and the log are currently the same party.**
The AgenTrust project runs the anchoring pipeline and hosts the canonical repository. Two organizations
we do not operate now hold registered mirrors: Sip Your Drink Ltd since 2026-09-20 and HORIZON
SHIELD since 2026-10-04, both matching canonical on 2026-10-07 by `tools/check_mirrors.py`. A
mirror protects readers only against a rewrite after it first synced, and only when someone
compares against it. A mirror run by the operator checks almost nothing. See [MIRRORS.md](MIRRORS.md) and
[docs/mirroring.md](docs/mirroring.md).

**Two checkpoints have witness receipts; one witness has a track record.**
Checkpoint 1's signing-body digest is included under a root signed by Action State's witness key.
The receipt returned on September 7, 2026 (Pacific time) verifies offline against an explicit
key pin, and matches the separately fetched receipt. See
[the evidence packet](docs/evidence/witness-2026-09-07/README.md). On October 20, 2026, a second
witness, operated by HORIZON SHIELD (which also runs a registered mirror), signed receipts for
checkpoints 1 and 2. Its key was first published that day and its log holds only those two
leaves. See [the second packet](docs/evidence/witness-2026-10-20-nenrin/README.md).

These are two demonstrations, not continuous or reciprocal witnessing. It does not
prove registry continuity, prevent split views, cover the June entry, or prove payload retention.
The JSON response reports `countersigned-observed`, but that grade is not signed inside this
receipt, and this receipt signs a Merkle root without a witness timestamp: the checkpoint
timestamp is the registry signer's assertion, and our capture time is an observer's local
record. Do not present either as a cryptographically authenticated witness time. Both are
properties of a receipt rather than of the profile. A witness may sign a registration time as
a CWT `iat` and its grade under a private-use label; where it does, `verify_witness_receipt`
reports `witness_time_established` and `grade_cryptographically_bound`, and where it does not,
both stay false. Read those two fields rather than this paragraph. They are read from the
receipt's protected header, which the witness signature covers, so a witness that later deploys
support for them changes what a subsequent receipt carries and cannot change what an issued one
carries. The September 7 receipt's protected header is algorithm and tree profile only
(`{1: -8, 395: 1}`, receipt SHA-256
`4e075e8494da20ab72a9b8077432663317c4dad58aa8f8fdcd452c166c20bdd7`), and all three captured
copies are those same bytes. The receipt binds the checkpoint's nine-field signing body by
digest; its signature and optional consistency proof are not included in that witnessed digest.
Registry signature verification is a separate check.

A witness upgrade does not re-stamp an existing checkpoint, and there is no path by which it
could. The witness registers a checkpoint by its content-addressed entry hash and deduplicates
on it, so re-submitting an already-witnessed checkpoint returns the original receipt, header and
all, rather than issuing a second one under the new code. That is the correct behaviour: a
witness that reissued a different receipt for a checkpoint it had already witnessed would be a
witness whose receipts are not final. The consequence for this registry is that a receipt
carrying `iat` or a signed grade requires a checkpoint the witness has not seen, which means the
log has to advance first. The September 7 Action State receipt for checkpoint 1 will read `witness_time_established: false` and
`grade_cryptographically_bound: false` for as long as it exists, and no deployment on either
side changes that. Confirmed with the witness operator on September 12, 2026, after their
deploy, and recorded here because both sides had assumed otherwise in their own runbooks.

Reformatting the submission does not get around that. The entry hash the witness deduplicates
on is SHA-256 of the signing-body digest, and that digest is computed from the nine signed
fields rather than from the submitted bytes, so every JSON spelling of the same checkpoint lands
on the same entry hash. Extracting checkpoint 1 from `registry/2026/09/01.ndjson` as sorted-key
compact JSON produces different bytes from the archived `checkpoint-1.json` and the same digest
`41138372adb1921186ca6a0dbc3433a0ea2f6475cb863205603ab1231968f99a` and entry hash
`dee1a92dad155b56f99cf2284e166e3b6b935528e6d27dec8a4f67bbed6dfab6`, which is what the witness
signed. This is a property worth stating rather than leaving to be rediscovered as a loophole:
the digest being field-derived is also why extracting a checkpoint for capture is safe.

`grade_cryptographically_bound` tests agreement, not a value. It is true only when the grade
signed under `-65537` equals the grade the HTTPS response reports, and no grade string appears
anywhere in the verifier: a signed `countersigned-observed` matching a reported
`countersigned-observed` binds exactly as a matching `mmr-verified` would. A witness that starts
signing a grade while its response body still reports a different one leaves the field false,
correctly, because a signed value that disagrees with the untrusted one binds nothing.

The next paragraph is about the Action State witness and its September 7 receipt. It is not a
description of the second witness. In
[the October 20 packet](docs/evidence/witness-2026-10-20-nenrin/README.md) the second witness
states that it runs both of this registry's chain checks over the files at the source commit
before it signs, and both of its receipts carry a signed `mmr-verified` equal to the grade its
response reports. That is that witness's own statement about what it did, to be read with the
limits the packet lists. It does not change what the Action State receipt carries.

The Action State witness originally reported `countersigned-observed`.
Since its December 2026 profile change, the grade for the same foreign-accumulator
observation is `observed-only` (see [#190](https://github.com/agentrust-io/trace-registry/issues/190)).
These are grades reported by the witness, not registry continuity or stronger proof.
`trace-registry/v1` is enrolled with that witness as a foreign accumulator: the witness observes,
timestamps and countersigns the checkpoint bytes it is sent, and does not verify this log's own
consistency proofs, so it does not check that a checkpoint extends the one before it. Consistency
across checkpoints is computed by a verifier of this registry, not certified by the witness. The
operator's conformance checker refuses to present a foreign accumulator as `mmr-verified`, as a
rule in its code rather than a default. The `mmr-verified` receipt the operator decoded after the
September 12 deploy came from `asg-selftest/v1`, a native log enrolled to exercise that path end to
end, and says nothing about what this registry's receipts carry. Confirmed with the operator on
September 12, 2026. Neither grade is a registered term, and the verifier reads the label as a
string.

### JSON-checkpoint receipt profile: January 2027 coordination (#190)

The accepted signed metadata set is a bilateral profile, not the set of fields
COSE or RFC 9597 permits in general. The protected header accepts only `alg` (1),
`kid` (4), `vds` (395, value 1), CWT claims (15) and the private-use grade
(-65537). CWT claims, if present, must carry `iat` (6); the only other accepted
claims are `iss` (1) and `sub` (2). For fully specified Ed25519 (`alg=-19`),
`kid`, `iss` and `sub` are required. Legacy `alg=-8` receipts may omit the
identity fields; any that are present must pass exactly the same checks.

- `kid` is the first 16 lowercase hexadecimal characters of SHA-256 over the
  configured raw witness public key, encoded as a CBOR byte string of 16 ASCII
  bytes (not text and not the raw eight digest bytes).
- `sub` is the lowercase 64-character hex entry hash, a CBOR text string, derived
  from the checkpoint signing-body digest for this JSON route.
- `iss` is the exact caller-configured non-empty issuer string, a CBOR text string.
  A receipt carrying it is refused if the caller supplied none. For the Action
  State witness, the operator confirmed `did:web:witness.agentactioncapsule.org`;
  the verifier never discovers trusted identity from a receipt or DID document.
  Supply `--expected-witness-issuer` to the receipt CLI or capture tool,
  or `expected_witness_issuer` to the Python API.

The original checkpoint and inclusion proof checks stay in force. This is a
JSON-checkpoint profile, not support for COSE checkpoint continuity labels,
general CWT claims, key discovery, or a new anchor format. Any other protected
header or claim is refused; the same strict COSE decoding rules apply.
For key rotation, archive the independently accepted old public key alongside
the issued receipt; a new key has a new derived `kid` and does not authenticate
the old signature. The issuer does not change with that witness's key rotation.
The older archived receipts still verify with their existing pins and without
an issuer argument. The witness extra requires scitt-cose 0.8.1 or later for
the reviewed algorithm and decoding support.

The grade label `-65537` remains provisional, chosen from the private-use range
by bilateral agreement rather than registered. Its value is still opaque and
counts as bound only if it equals the response's reported grade. A signed
`iat` must fall between the checkpoint timestamp and the verifier's current
time plus 300 seconds of skew. A witness cannot register a checkpoint that did
not yet exist or stamp a future time, but may countersign an older checkpoint
later. Neither the grade nor the timestamp establishes continuity, freshness
of a registry head, or independent key discovery.

## What is in the log today

**Three entries, a very small log.**
`registry/2026/06/12.ndjson` is a software-only launch-day example with advisory enforcement and a
zeroed measurement. `registry/2026/09/01.ndjson` is a demonstration anchor produced for a
conference session. Both were produced by us. `registry/2026/09/25.ndjson` is a Level 0 record
(software-only, zeroed measurement) of one run by `bernstein/3.20.0`, the first producer we do not
operate ([#84](https://github.com/agentrust-io/trace-registry/pull/84), [#85](https://github.com/agentrust-io/trace-registry/pull/85)). No outside producer has anchored a record carrying hardware evidence.

**Independent producers: one.**
Of the three registered producers, `bernstein/3.20.0` is the only one we do not operate. The
format is more valuable the more independent producers anchor into it.

## Operational boundaries

**Producer key trust is an out-of-band concern.**
Anchoring verifies a submission's signature against a registered producer key. Deciding that a
given producer key legitimately represents the organization it claims to is not something this
registry does or can do for you.

**Checkpointed, but only from the first checkpoint onward.**
Signed MMR checkpoints are built and running in the scheduled pipeline
([docs/checkpoint-architecture.md](docs/checkpoint-architecture.md)). Checkpoint 1 was published
on 2026-09-01 under `log_id trace-registry/v1`. Two consequences a verifier should know. The
checkpoint chain folds **only** entries that carry an `mmr_checkpoint`, so the pre-checkpoint
entry of 2026-06-12 was never a leaf of this log and is deliberately never folded in
retroactively. And a checkpoint attests consistency of the log's own history, which is not the
same as coverage: see "What an anchor does not prove" above.

**Reference tooling is one implementation, not the definition.**
The anchor construction is specified in [docs/anchor-format.md](docs/anchor-format.md) so that a
third party can write a verifier from that document alone. Where the tools in `tools/` and the
document disagree, the document is what other implementations were written against, and the
disagreement is a bug worth reporting.
