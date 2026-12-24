# Proposal: reconcile an unknown witness submission

Status: informative design draft for #144; no deployment or protocol change.
Readback applies to `unknown` records only. An `inflight` record stays with
operator investigation under #144: a live worker is not presumed dead after a
timeout. Reopen that scope only after a worker-ownership and completion-race
rule is accepted. A timeout does not prove that the witness failed to commit.

## Proposed operator flow

1. Freeze the original attempt: source checkpoint bytes, submission digest,
   witness identity, pinned verification policy and attempt identifier. Preserve
   the journal's exact-bytes-plus-policy identity separately from the checkpoint
   signing-body digest and legacy entry hash.
2. First run the existing `src/trace_verify/_witness.py` `verify` function on
   responses already retained by this attempt, against that frozen checkpoint
   and policy. A response that passes follows steps 4 to 6 with its retained file
   recorded as the verification basis; make no lookup request for that result.
   Do not reconstruct a POST or describe this as successful capture.
3. If retained evidence does not establish inclusion, fetch readback only from a
   separately configured witness endpoint, once its operator confirms the contract.
   The candidate is `GET {configured_witness_base}/v1/inclusion/{checkpoint_signing_digest}`.
   Never follow an evidence-supplied URL without the existing network policy.
4. Verify the evidence with the existing verifier, including checkpoint signing-body
   binding, expected registry identity and pinned witness key. The response requires
   `entry_hash`, `receipt_b64`, `leaf_index`, `tree_size` and
   `entry_hash_scheme`; the last must be `legacy`. These fields are necessary,
   not sufficient: every existing verification check must pass. Archive the response,
   verification inputs, result and fetched/retained basis in a new immutable attempt
   directory before any promotion; preserve the original retained evidence.
5. In one journal transaction, require the row still to be `unknown` and compare
   the current attempt and policy identity with the frozen values. Only matching
   authenticated inclusion may promote it to `verified` through this separately
   recorded reconciliation path. Both submission completion and reconciliation
   must prevent stale workers or concurrent reconcilers from overwriting outcomes.
6. Missing data, timeout, HTTP 404, malformed data, wrong key, wrong checkpoint or
   an unauthorized policy change leaves the attempt unresolved. A negative HTTP
   lookup is not proof of absence. Conflicting authenticated responses are retained
   for investigation. Revoked or uncertain key-policy cases remain unresolved
   pending explicit independent authorization. Never discover replacement keys from
   a response; preserve both policies and the authorization if migration is approved.

A verified match authenticates inclusion of the checkpoint signing body, not which
submission attempt caused it, exactly-once submission or full-envelope witnessing.
Capture has its own contract: the POST and both GETs must succeed with identical
receipt bytes. Reconciliation does not retroactively satisfy that contract.
No resubmission or reset to `pending` follows from this flow. Retry requires a
separate accepted idempotency/absence contract; this draft supplies none.

## Recorded disposition and remaining decisions

The [maintainer disposition](https://github.com/agentrust-io/trace-registry/pull/156#issuecomment-7831895330)
accepts the bounded scope with the retained-response step and explicit response
members above. The [boundary clarification](https://github.com/agentrust-io/trace-registry/pull/156#issuecomment-7857565418)
accepts `unknown` only. This is not final Project Lead approval of verification
semantics under GOVERNANCE.md.

The archived digest-route response in
`docs/evidence/witness-2026-09-07/witness-inclusion.json` lacks
`entry_hash_scheme`. It cannot satisfy the existing verifier as stored. Do not
insert that member into received evidence to make a response pass. A live route
returning the same shape cannot resolve an attempt through this flow.

| Question | Disposition or remaining owner |
| --- | --- |
| Lookup identity | Checkpoint signing-body digest is the candidate; journal and legacy entry identities remain distinct |
| Verification semantics and key/revocation policy | Maintainer accepts the existing verifier and conservative unresolved default above; Project Lead retains final authority |
| Supported digest endpoint and response profile | Witness operator StevenMih must confirm support and all five required members, including `entry_hash_scheme=legacy`, through #53 or this PR |
| Receipt retrieval retention guarantee | Witness operator must confirm how long receipts remain retrievable |
| Deferred operator confirmation | lywinged owns reopening the disposition when the operator answers; link an answer on #53 back to this PR |
| Local archive retention and deletion | Deployment decision; no deletion policy introduced |
| Idempotent retry or non-inclusion proof | Deferred to a separately accepted contract; neither assumed |

## Implementation acceptance cases after agreement

Use a local signed witness fixture with independently pinned keys. Cover a matching
retained POST or log-id response with no network request, and matching fetched
readback when no retained response passes. Both paths record their actual evidence
basis. A committed submission with a lost ACK becomes verified once through
reconciliation, without relabelling the original capture as successful.

For each of the five required response members, cover omission and a valid twin.
The unmodified archived digest response stays unresolved. Wrong key, changed
checkpoint, truncated response, unsigned absence and revoked/uncertain key policy
remain unknown. Conflicting authenticated evidence requires investigation.
Concurrent workers and a crash before/after archival or the journal transaction
must not lose original evidence, overwrite another outcome or cause resubmission.
An `inflight` row is never promoted by this flow. A changed policy cannot reuse
an earlier reconciliation verdict. Each rejection gets a passing control and a
test that fails when its guard is disabled.

These are planned acceptance cases, not executed runtime tests. This document
establishes no witness availability, transparency completeness, exactly-once
delivery or deployment acceptance. No external witness is contacted.
