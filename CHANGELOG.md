# Changelog

Notable changes to the TRACE Registry and the `trace-verify` package. Format
loosely follows [Keep a Changelog](https://keepachangelog.com/).

Two different things are versioned here and they move independently:

- **The registry** is append-only and has no version. Entries under `registry/`
  are never rewritten; see [GOVERNANCE.md](GOVERNANCE.md).
- **`trace-verify`**, the packaged verifier, uses semantic-ish versioning while
  pre-1.0 and is published to PyPI.

## Unreleased

- **Accept the coordinated JSON-checkpoint witness receipt profile (#190).**
  Ed25519 (-19) requires signed `kid`, `iss` and `sub`; validate them against
  the configured witness key, caller-supplied issuer and computed entry hash.
  Legacy -8 receipts may omit these fields but validate any present. Unknown
  headers/claims, malformed encodings and mismatches remain refused. Receipt CLI
  and capture accept `--expected-witness-issuer`; witness extra now requires
  scitt-cose >=0.8.1 (the hash-locked CI version). Existing archived receipts and
  registry anchor proofs are unchanged. The `observed-only` grade does not
  establish registry continuity.

- Bound a signed witness `iat` by the verifier's clock instead of 30 days after
  the checkpoint. `iat` must be at or after the checkpoint timestamp and at most
  300 seconds past the verifier's current time (`verify()` takes an injectable
  `now`). A receipt dated in the verifier's future is refused, and a witness
  that joins later may countersign an older checkpoint.

- **Name the CLL revision and run the -02 vectors in CI (#178).**
  `docs/mmr-checkpoint.md` now says the MMR construction follows
  `draft-mih-scitt-checkpointed-local-log-02` and the SCITT MMR profile, and that
  the checkpoint is the registry's JSON form rather than -02's COSE wire form. It
  gives the field mapping and the places `trace_verify` differs from -02.
  `tests/test_mmr_kat39.py` runs the -02 known-answer vectors (pinned in
  `tests/fixtures/cll-02/`): the log at every prefix, the four-checkpoint chain
  through `verify_checkpoint_link` and `verify_checkpoint_chain`, and the
  negative cases. No verifier behavior changes.

- **Enforce `registry-anchor-v1` section 1 profile in `canonical_claim_bytes`,
  reject private JWKs, and harden MMR/JSON parsing (#146).**
  `canonical_claim_bytes` and `anchor_profile_violation` in `trace_verify` and
  `tools/` now refuse floats, integers outside `-(2^53-1)..2^53-1`, and unpaired
  UTF-16 surrogates (`U+D800..U+DFFF`) in object keys and strings.
  `verify_claim_signature` and `tools/validate_producers.py` reject RFC 7517 /
  RFC 7518 / RFC 8037 private or symmetric JWK parameters (`d`, `p`, `q`, `dp`,
  `dq`, `qi`, `oth`, `k`) and non-canonical base64url `x` encodings.
  `trace_verify._mmr` proof deserialization and verifiers require exact `int`
  values (`type(v) is int`), and `tools/verify_inclusion.py`,
  `tools/verify_checkpoint_chain.py`, `tools/validate_registry.py`, and
  `tools/validate_producers.py` reject duplicate JSON object member names via
  `loads_unique`.

- Declare `leaf_subject` on new batch entries independently of canonicalization.
  Preserve legacy bytes and require retained input plus inclusion to establish
  an unmarked subject; without retained evidence report `unknown`.

- **Security contact changed.** The canonical repository in `mirrors.json`
  and `MIRRORS.md`, and the `cmcp-gateway/0.1.0` and
  `verifiable-agent-summit-demo/0.1.0` producer key files, now list
  `imransiddique@live.com`. Producer keys are unchanged.

- **Registry and producer validators read a schema pattern as a whole-string
  match.** `tools/validate_registry.py` and `tools/validate_producers.py` took
  `jsonschema`'s default pattern search, and Python's `$` also matches just
  before a trailing newline, so an entry whose `ts`, `merkle_root` or
  `batch_id` ended in `\n` passed the CI gate. A registry entry cannot be
  rewritten once it is appended, so a value that a stricter reader then
  refuses would stay in the log. The validators now use
  `tools/schema_validation.py`, and a test pins that every schema pattern is
  anchored at both ends. The schemas themselves are unchanged.

## [0.4.3] - 2026-09-30

- **Duplicate JSON members are refused.** The `trace-verify` CLI parsed the
  claim, proof, receipt and entry files with last-wins `json.loads`, so a claim
  carrying a member twice verified over one value while a first-wins reader of
  the same file saw the other. It now uses `loads_unique` at all four parse
  sites and exits 2 with `duplicate JSON member name` (#104).

## [0.4.2] - 2026-09-26

- **Malformed input fails, it does not raise.** `CheckpointRecord.from_dict`
  raises `ValueError` for a missing or mistyped member (it raised `KeyError`
  or `TypeError`), and now refuses a boolean, float or numeric-string
  integer. `verify_checkpoint_link` returns a failure for a non-string root
  instead of raising `TypeError`. `InclusionProof.from_dict` and
  `ConsistencyProof.from_dict` raise `InvalidArgumentError`. A non-string
  `canonicalization_id` is an `UnknownCanonicalizationError`. `trace-verify`
  exits 2 for a file that is not UTF-8 or is nested too deeply, and `chain`
  reports a malformed checkpoint as a failure; both printed tracebacks. The
  aggregator answers 400 to a body nested too deeply to parse, where the
  handler thread died without a response. Found by the new ClusterFuzzLite
  targets in `.clusterfuzzlite/`.
- **Checkpoint key continuity. Key rotation is now refused.**
  `trace-verify chain` fails a link whose `key_id` differs from the previous
  checkpoint's. Each checkpoint names its own key, so a chain that changed
  signers midway used to verify clean. The chain format has no rotation
  statement, so a checkpoint signed by a new key is a break, not a
  continuation: there is no supported way to rotate the checkpoint key and
  keep the chain verifying. The pipeline also refuses to extend a published
  chain when the configured signing key is not the one that signed the last
  checkpoint.
- **Claim profile at intake.** The pipeline, the aggregator and
  `tools/anchor.py` now refuse a claim that registry-anchor-v1 section 1
  excludes: a non-integer number, or an integer outside
  -(2^53-1)..2^53-1. They anchored these before, producing leaves the
  conformance suite rejects. A claim with a duplicate member name is refused
  too: `json.loads` kept the last value, so the signature covered one value
  while the transmitted bytes carried both. Every claim already anchored is
  inside the profile.
- **Intake.** A staged record whose `producer` is an array or object is
  rejected by name. It used to raise `TypeError` and abort the scheduled run
  for every producer; in the aggregator it killed the flush thread, so every
  later submit timed out. CI now dry-runs staged records, so a record the
  pipeline would reject fails its pull request instead of main.
- **Append-only gate.** `tools/check_append_only.py` diffs with `--no-renames`
  and fails when the base SHA does not resolve. A renamed day file used to be
  reported under its new name only, and an unresolvable base (a force-push)
  skipped the check.
- `trace-verify --json` prints one JSON document when the signature does not
  verify; it printed two.
- `trace-verify --entry-url` follows a redirect only to an allowlisted https
  host. The allowlist was checked on the first URL only, and urllib followed
  any redirect after it.
- The aggregator server caps request bodies at 4 MiB (413) and answers a
  missing, negative or malformed `Content-Length` with 400. A missing or
  negative one used to block the handler thread.
- **`trace-verify chain` with no checkpoints exits 1** (#88). It exited 0
  and, with `--json`, reported `verified: true` for input that contained no
  checkpoint at all. It now prints `NOT VERIFIED`, and `--json` reports
  `verified: false`, `checkpoints: 0`, `reason: "no_checkpoints"`.
- `tools/capture_witness_receipt.py --registry-entry` lifts the
  `mmr_checkpoint` out of a registry entry file, with `--batch-id` to pick
  one from a multi-line file (#78). Sending the whole entry made the witness
  register a digest over the wrong object.
- Repository only, nothing shipped: ruff runs in CI (#96), workflow write
  permissions are scoped to the job that uses them (#95), the anchor pipeline
  installs its runtime dependencies (#89), and the maintainer approval check
  matches repository access (#92).

## Earlier releases (0.3.1 to 0.4.1)

- **`trace-verify` 0.4.1: verifying a claim no longer needs a clone.**
  `--entry-url` fetched the registry entry and stopped there. The producer key
  still had to be on disk, so a reader without a clone got
  `no registered key for producer '...'` and exit 1. The honest workaround was
  `--no-verify-signature`, which checks inclusion and not authorship: the weaker
  half of the answer, reached by turning off the stronger half.

  The key now comes from the same allowlisted host as the entry. The producers
  base is derived from the entry URL, the derived URL is re-checked against the
  allowlist so derivation cannot smuggle a fetch past the SSRF guard, and the
  fetched file lands under the name the existing loader expects, so the
  producer-id validation that keeps a crafted id inside the directory still
  runs. `--producers-url` overrides the derivation; `--producers-dir` still
  takes a local directory, and the two are mutually exclusive.

  The output names the source when a key came over the network, in text and as
  `producer_key_source` in `--json`. A key fetched from a host is a different
  trust statement from one already on disk and the OK line should not blur them.

  0.4.0 shipped a README that claimed `--entry-url` was enough on its own. It
  was not. This is that claim made true rather than withdrawn.

- **One install answers all three questions (`trace-verify` 0.4.0 CLI).**
  Inclusion had a command. Chain verification was a Python API with no command.
  Witness-receipt verification was not in the package at all. The second and
  third were reachable only by cloning this repository, which is the wrong ask
  for a public accountability layer.

  ```
  trace-verify --claim C.json --proof P.json --entry E.ndjson   (unchanged)
  trace-verify chain E.ndjson [MORE...]
  trace-verify receipt --checkpoint CP.json --response POST.json \
      --registry-key HEX --witness-key HEX --expected-log-id ID
  ```

  The inclusion check keeps its bare-flag form, so every invocation written
  against 0.3.x runs unchanged; only the two literal subcommand tokens route.

  The substantive half is `verify_chain_against_entries`, moved out of
  `tools/verify_checkpoint_chain.py` into `trace_verify._checkpoint` and
  exported. It rebuilds the MMR from the raw entries and compares it to what
  each checkpoint claims, which is what catches a quiet edit to an
  already-anchored entry: such an edit leaves every checkpoint record's own math
  self-consistent, so the chain check still passes and only the recompute fails.
  That check existed here and nowhere a pip user could reach it.

  The witness verifier moves from `tools/verify_witness_receipt.py` into
  `trace_verify._witness`. cbor2 and scitt-cose stay imported inside `verify()`,
  so the inclusion-only reader still imports the package without a CBOR stack,
  and they arrive through a new extra: `pip install "trace-verify[witness]"`.
  Both `tools/` scripts stay, re-exporting rather than reimplementing.

- **The published CLI reported the wrong version, and now cannot.**
  `trace-verify` 0.3.0 and 0.3.1 both answered `--version` with `0.1.0`:
  `__version__` had not moved since the package was first cut in #19, and
  nothing compared it to anything. A reader reporting a bug was giving us a
  version string that named neither the release they had nor the code in it.
  A test now pins `__version__` to the `pyproject.toml` version, and the publish
  workflow refuses to build unless the release tag matches both.

- **`scitt-cose` pinned to 0.3.0 and the witness lock made reproducible** (#74).
  0.3.0 reports `iat` and unrecognised protected labels, so a third party
  verifying with the neutral library alone sees that the September 7 receipt
  carries no signed witness time, rather than not looking for one. It verifies
  that packet identically: same signing digest, root, coordinates and the same
  four false limits. `requirements/witness.in` was added because `witness.txt`
  was the only lock in the repository whose hashes could only be moved by hand.

- **Package URLs point back at this repository.** Homepage, Bug Tracker and
  Changelog moved to trace-spec while trace-registry was private, because a link
  into a private repo is a 404 to every reader of the package. It is public now.
  The tutorial and anchor-format links stay at trace-spec, which is where the
  normative text belongs. A test asserts that any URL naming a file in this tree
  names one that exists.

- **The README leads with `pip install` instead of `git clone`.** The three
  questions are one command each, and `--entry-url` fetches a registry entry
  over https from an allowlisted host, so answering the first needs no clone at
  all.

- **`trace-verify` 0.4.0: the CLL (Checkpointed Local Log) checkpoint chain
  -- cryptographic consistency between anchoring runs, not just git commit
  history.** Every anchored registry entry now also folds as one leaf into a
  single, append-only Merkle Mountain Range (MMR) spanning the whole
  registry, and carries a signed `mmr_checkpoint` (constant-size regardless
  of log volume, `O(log n)` per append, no per-batch tree rebuild) proving
  it mathematically extends the previous entry's checkpoint -- not merely
  that the two records' `prev_root`/`root` fields happen to match (field
  equality alone is not sufficient evidence of an honest extension; a real
  MMR consistency/extension proof is required and enforced, see
  `docs/mmr-checkpoint.md`). Conforms to
  `draft-mih-scitt-checkpointed-local-log`, and reuses the exact same
  checkpoint field set and MMR construction already shipped in
  `capsule-emit`/`capsule-ledger` (pinned against the same 39-node
  MMRIVER-draft KAT vector, `tests/test_mmr_kat39.py`) rather than a
  divergent format. Existing per-batch RFC 6962/9162 inclusion proofs
  (`merkle_root`, `tools/verify_inclusion.py`) are completely unchanged and
  unaffected -- this is additive. New: `trace_verify._mmr`,
  `trace_verify._checkpoint` (`CheckpointRecord`,
  `verify_checkpoint_signature_offline`, `verify_checkpoint_link`,
  `verify_checkpoint_chain`, all exported from `trace_verify`),
  `aggregator/_mmr_log.py`, `tools/verify_checkpoint_chain.py` (reference
  verifier CLI), and an optional `mmr_checkpoint` object on
  `schema/registry-entry.schema.json`. Complements, and does not replace,
  `docs/checkpoint-architecture.md` (issue #17)'s separate, not-yet-
  implemented proposal for a second-level tree over batch roots at high
  volume -- see `docs/mmr-checkpoint.md` for how the two relate.

- **`trace-verify` 0.3.3 (additive, not breaking): the anchor-leaf
  construction is now a declared, registered `canonicalization_id`
  (docs/anchor-format.md section 0), not an assumed fact of the format.**
  Two CPB anchor-leaf constructions are first-class and permanently valid --
  neither deprecates the other: `sorted-key` (unchanged default) and
  `as-transmitted` (offered on technical merit: no re-serialization of an
  already-signed object). `trace_verify._verify.canonical_claim_bytes()` /
  `verify_inclusion()` (and their `tools/` mirrors) each gain two new
  keyword-only parameters, `canonicalization_id` and `raw_bytes`, both
  optional; every original positional parameter keeps its name, order, and
  default behavior. **Every existing call site -- `canonical_claim_bytes(claim)`,
  `verify_inclusion(claim, leaf_index, audit_path, leaf_count, merkle_root)`
  -- returns byte-for-byte what it always has.** `tools/anchor.py`,
  `tools/batch_anchor.py`, `aggregator/_core.py`, `trace_verify._verify` and
  `tools/verify_inclusion.py` all now emit `canonicalization_id` on every new
  registry entry (a data field, not a call-signature change). Entries
  anchored before this field existed carry none; the vintage rule infers
  `sorted-key` for those (the only construction that existed at the time),
  never `as-transmitted`. A `canonicalization_id` naming a real but
  wrong-layer CPB construction (e.g. `jcs`, the signing-layer algorithm) now
  fails loudly with `MismatchedCanonicalizationLayerError` instead of a
  silent non-verify -- the #111 trap this closes by declaration rather than
  by forcing a choice. `schema/registry-entry.schema.json` gained an
  optional `canonicalization_id` enum field. `CONTRIBUTING.md` step 4 also
  corrected: it demonstrated signing with sorted-key JSON, which has not
  matched `_signature.py`'s RFC 8785 (JCS) requirement since 0.3.0.

- **`trace-verify` 0.3.2 binds all three producer identities before reporting
  verified.** The signed claim producer, anchored registry-entry producer, and
  selected producer-key record must agree. Key records must also declare
  Ed25519 and carry an OKP/Ed25519 JWK; signature and key encodings are strict,
  unpadded base64url of the required lengths. This closes a consumer-boundary
  gap where inclusion and a valid signature could be reported together even
  though the registry entry named a different producer.

- RFC 8785 is now a base dependency because signature verification is the CLI's
  safe default. A plain `pip install trace-verify` no longer installs a command
  that necessarily fails until the historical `[signature]` extra is added.
  The extra remains as an empty compatibility alias.

- The runtime `trace_verify.__version__` now matches the distribution version;
  it had remained at `0.1.0` while package releases advanced.

- **`trace-verify` 0.3.1: the published package pointed its Documentation and
  Homepage at a private repository (trace-spec#138).** The `[project.urls]` fix
  landed on `main` after `v0.3.0` was tagged and without a version bump, so PyPI
  has been serving the old metadata ever since. Anyone installing `trace-verify`
  and following its Documentation link to the anchor format got a 404, which is
  the normative rule the package implements.

  The version bump is the fix. Nothing in the URLs needed changing; they were
  already correct in the tree.

- **`docs/anchor-format.md` is now a pointer rather than a second copy.** The
  normative document is `trace-spec/spec/registry-anchor-v1.md`, which is public
  and already the more complete of the two, carrying the canonicalization warning
  in §0, the `transparency` claim relationship in §6, reference implementations in
  §7 and conformance in §8. Two copies of a normative canonicalization rule, one
  of them unreachable by the readers who need it, is how implementations end up
  disagreeing about which serialization a layer uses.

- **Licensing split: Apache-2.0 for code, CC BY 4.0 for registry data, schemas and
  docs.** The repository declared CC BY 4.0 in full, including the Python under
  `src/`, `tools/` and `aggregator/`. Creative Commons recommends against CC
  licenses for software: no patent grant, no software-tailored warranty
  disclaimer, and not OSI-approved, which some corporate policies reject outright.
  Mirroring this registry means running that code, and an independent mirror is
  the mechanism that makes the operator checkable, so the code has to carry a
  licence a mirror operator's legal team will accept.

  Done before publication deliberately. Relicensing needs contributor agreement,
  and the contributor set only grows once a repository is public. It is clean
  today: `git log --format='%an' -- src/ tools/ aggregator/` returns one human
  author, plus dependabot for workflow bumps.

  `trace-verify` 0.2.0 is on PyPI declaring `CC-BY-4.0` in its metadata. The
  package metadata now says `Apache-2.0`; a republish is needed for the published
  metadata to match.

- `.gitignore` covers `dist/`, `*.egg-info/` and `.venv/`. It listed only
  `__pycache__/`, so a local build of the package sat untracked-but-not-ignored,
  one `git add -A` away from being committed.

- Public-readiness pass: governance, maintainers, roadmap, this changelog,
  `NOTICE`, `CODEOWNERS`, Dependabot config, and issue/PR templates.

## trace-verify

### 0.3.0

- **The signature pre-image is now RFC 8785 (JCS). Published 0.2.0 verified non-ASCII records against bytes the producer never signed.** `canonical_body_bytes` built the pre-image with `json.dumps(sort_keys=True, ensure_ascii=True)` while `agentrust_trace.sign_record` signs through `rfc8785.dumps`. The two agree on ASCII and diverge everywhere else, so signer and verifier were computing different bytes for any record carrying an accented character, a non-Latin script, or an emoji.

  **The failure mode is rejection, not acceptance.** A record whose bytes the verifier reconstructs differently fails its signature check, so 0.2.0 rejected valid records; it did not accept invalid ones. No advisory, because nothing was forgeable through this. It was still wrong in the one function whose whole job is reproducing what a producer signed.

  **Behaviour change, which is why this is 0.3.0 rather than 0.2.1.** Signature verification now *refuses* rather than guessing when `rfc8785` is unavailable: `pip install "trace-verify[signature]"`. Falling back to a canonicalization that only agrees on ASCII is how the defect shipped in the first place, so the fallback is gone and the error says what to install.

  Scope is one function, deliberately. Four other `json.dumps(sort_keys=True, ...)` sites in this repository are correct: the **anchor leaf** is defined as sorted-key JSON by `docs/anchor-format.md` §1 and must not move. The two canonicalizations at two layers are the trap that document's §0 exists to name, and fixing the wrong one would have created the very bug it warns about.


### 0.2.0
- Producer signatures are **verified before anchoring**, and verification is on by
  default rather than opt-in. Adds an SSRF allowlist for producer key fetching.
  Anchoring an unverified claim would have let a producer put anything into the
  record, which is the one thing the registry must not permit.
- Anchor commits are signed and verified in CI, and the checkout in the anchor
  pipeline is pinned by SHA.
- Schema fix: batch entries without `entry_type` no longer trigger the checkpoint
  required-fields branch.

### 0.1.0
- `trace-verify` packaged as an installable CLI and published to PyPI via trusted
  publishing.

## Registry

### 2026-08
- Anchor pipeline runs on a 15-minute schedule. It has produced no new entries
  since the June entry below, because there is no production claim volume yet;
  a run with nothing to anchor is a no-op by design, not a failure.

### 2026-06
- Log aggregator service and the checkpoint architecture
  ([docs/checkpoint-architecture.md](docs/checkpoint-architecture.md)) designed for
  the volumes that would make one-line-per-batch impractical. Designed, not yet
  needed: the thresholds that would trigger it are in that document.
- Automated anchoring pipeline.
- Mirror network: [MIRRORS.md](MIRRORS.md), `check-mirrors` workflow, and
  [docs/mirroring.md](docs/mirroring.md) for running an independent copy.
- Producer key registry with Ed25519 signature verification.
- CI enforces append-only, monotonic timestamps, and producer ID format. This is
  the mechanical half of the append-only rule; the governance half is in
  GOVERNANCE.md.
- Anchor format specified ([docs/anchor-format.md](docs/anchor-format.md)), verifier
  tooling shipped, and the first real entry landed
  (`registry/2026/06/12.ndjson`).
