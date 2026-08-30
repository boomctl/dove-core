# OSS build list: dove-core

**Status:** planning queue, not a release promise.
**Scope:** the open-source Rust library, self-hosted backend, gate, provisioner, and embedded browser pages.
**CLI dependencies:** [dove CLI build list](https://github.com/boomctl/dove/blob/main/docs/BUILD_LIST.md).

## Hard boundary

This list excludes a desktop application, hosted Dove service, accounts, billing or credits, OIDC, organization policy, scanning, and enterprise controls. Core APIs should remain reusable, but no work item may introduce those products by implication.

## Agent operating contract

1. Select one CORE item and map its public API, persistence, gate routes, IAM, and browser effects before editing.
2. Current source and tests define shipped behavior. `docs/REQUEST.md` currently contains stale design details; CORE-000 exists to reconcile it.
3. Preserve the no-terminal-I/O boundary and typed `Progress` / `Error` contracts.
4. Preserve fragment secrecy, local cryptography, explicit user action, authenticated chunk framing, and unfurler-safe page loads.
5. Test pure policy helpers separately from AWS integration surfaces.
6. Update the CLI build-list dependency, public docs, and agent context when a contract changes.

## Recommended order

| Order | ID | Outcome | Enables |
|---:|---|---|---|
| 0 | CORE-000 ✅ done | Source-aligned request documentation | Safe planning |
| 1 | CORE-001 ✅ done | Honest one-file request and PIN boundaries | DOVE-001 |
| 2 | CORE-002 ✅ done | Request browser preflight and bounded memory story | Safer uploads |
| 3 | CORE-003 ✅ done | Request revoke/lifecycle API | DOVE-003 |
| 4 | CORE-004 ✅ done | Typed provision and destroy plans | DOVE-004, DOVE-007 |
| 5 | CORE-005 ✅ done | Reusable named input source | DOVE-005 |
| 6 | CORE-006 | Versioned backend helper protocol | DOVE-008 |
| hold | CORE-007 | Build-time page theming contract | Deferred |
| later | CORE-008 | Streaming/resumable browser request upload | Larger requests |

## CORE-000 — Reconcile request documentation with shipped source

**Priority:** P0 documentation correctness — **✅ DONE:** `docs/REQUEST.md` rewritten as a shipped-implementation reference (routes/methods, state fields, counters, 512 MiB, ledger custody, one-file behavior, share-vs-request PIN semantics) with a source-link audit; no desktop/hosted roadmap.

**Problem:** `docs/REQUEST.md` still says implementation-ready design, describes a presigned PUT/302 flow, says request PINs are folded into the content key, and mentions desktop behavior. Current source ships a presigned S3 POST plus `/done` confirmation, uses the fragment secret directly as the request content key, and must remain OSS-only here.

**Recommendation:** rewrite the document as a shipped implementation reference. Record route methods, state fields, counter semantics, the 512 MiB policy, local ledger custody, one-file terminal behavior, and request PIN semantics from current source/tests. Move genuinely future choices into a clearly labeled final section.

**Acceptance evidence:**

- Every route and method matches gate source.
- The document contains no desktop or hosted-service roadmap.
- PIN semantics are explicitly different for outgoing shares and requests.
- A source-link audit names the tests that lock the contract.

## CORE-001 — Enforce the v1 one-file and PIN contract in core

**Priority:** P0 — **✅ DONE:** `src/policy.rs` `validate_uploads`/`validate_pin` (4–6 digits) enforced before DDB/S3 on both share + request paths; request key stays the raw fragment.

**Problem:** `CreateRequest.uploads` accepts arbitrary values although the current object/state model completes after one file. Core callers can also provide PIN strings the default browser cannot enter.

**Recommendation:** reject request upload budgets other than one until a multi-file design exists. Add shared PIN validation for 4–6 ASCII digits and use it for both share and request entry points. Keep request encryption keyed by the fragment secret; the PIN remains online authorization only.

**Likely files:** `src/request.rs`, `src/backend/self_hosted.rs`, crypto/policy helpers, unit and gate tests.

**Acceptance evidence:**

- Invalid budgets and PINs fail before DynamoDB or S3.
- Browser-generated and Rust-generated policy agree.
- Existing one-file request golden fixtures remain byte-compatible.
- Error variants are typed enough for CLI and page copy.

## CORE-002 — Fail request uploads before buffering unsupported files

**Priority:** P0 — **✅ DONE:** `/rmeta` surfaces `max_upload`; the page rejects an over-cap file at selection + before encrypt/`/up` (never buffers, never burns a handout); drift-guarded (`served_page_upload_cap_matches_module`). — **✅ DONE:** `/rmeta` now returns `max_upload`; the page reads it and rejects an oversized file at selection and again before requesting an upload grant, with an accessible error and no `arrayBuffer`/`/up`/S3/`/done` call. Boundary (cap-1/cap/cap+1) tested via `assets/byte-compat-harness.mjs` + `tests/browser_crypto_compat.rs`.

**Problem:** the request page calls `file.arrayBuffer()` before the 512 MiB S3 policy rejects an oversized upload. That can consume substantial memory and fails too late.

**Recommendation:** check the selected file size before encryption and again immediately before requesting an upload grant. Show an accessible, terminal size error without incrementing upload-handout attempts. Keep the S3 `content-length-range` condition as defense in depth. Document that browser memory headroom varies even below the cap.

**Likely files:** `assets/request.html`, gate response helpers, page/gate tests.

**Acceptance evidence:**

- A file over the limit never calls `arrayBuffer`, `/up`, S3, or `/done`.
- The error announces the exact cap and returns focus to file selection.
- Boundary tests cover cap minus one, cap, and cap plus one.
- Page load and file selection alone remain side-effect free.

## CORE-003 — Add request revocation and lifecycle primitives

**Priority:** P1 — **✅ DONE:** `SelfHosted::revoke_request(id, delete_object, progress)` marks the row revoked via a scoped-key, idempotent, conditional DynamoDB `update-item` (never `request_ledger::remove`); the gate's `/up`/`/done` refuse and `/rmeta` reports `status: "failed", reason: "revoked"` (ranked above locked/rate-limited/expired/waiting, below received). See `docs/REQUEST.md`'s "Revocation" section.

**Problem:** the current core can create, inspect, and collect a request but cannot intentionally close it before expiry.

**Recommendation:** add typed `revoke_request` behavior to `SelfHosted` and the gate/policy layer. Define idempotence for waiting, received, failed, expired, and already-revoked states. Delete a request object only when the caller explicitly chooses that operation; keep local-ledger deletion outside the remote primitive.

**Acceptance evidence:**

- A revoked request cannot obtain a new upload grant or complete.
- Revoke is idempotent under concurrent gate activity.
- Object deletion and policy closure have recoverable partial-failure reporting.
- No fragment secret is required by the gate.

## CORE-004 — Model provisioning and teardown as typed plans

**Priority:** P1 — **✅ DONE:** typed `ProvisionPlan`/`DestroyPlan` + NUL-delimited sorted `fingerprint` (`src/provision/plan.rs`); read-only `plan_provision` resolver (`resolve.rs`); `apply_provision` drift-refusal with `provision_full`/`provision_simple` re-expressed byte-identically over plan+apply, plus `front_gate` recreate/repoint-on-missing (`apply.rs`, `cloudfront.rs`); `plan_destroy`/`apply_destroy` teardown with safe-default retention (non-empty bucket + live table/secret) and fresh-read re-derivation at apply time (`destroy.rs`); IAM scope tests; shared read funnel (`io.rs`) with one release-enforced `READ_ONLY_CALLS`. All 4 acceptance criteria met; whole-branch reviewed (opus) + fixed. 209 lib tests.

**Problem:** core provisioning is non-interactive but does not expose a complete read-only plan or teardown model for a caller to confirm safely.

**Recommendation:** introduce typed `ProvisionPlan` and `DestroyPlan` values with exact account, region, resource identifiers, intended mutations, retained data, and risk flags. Apply methods must consume an unchanged plan or verify a fingerprint so the confirmed target cannot drift. Teardown defaults to retaining non-empty buckets and secrets needed by outstanding shares.

**Acceptance evidence:**

- Planning performs no mutating AWS calls.
- Apply refuses identity, region, config, or plan-fingerprint drift.
- Reconcile and teardown operations are resumable and idempotent where possible.
- IAM tests prove operations remain scoped to the selected deployment.

## CORE-005 — Introduce a reusable named input source

**Priority:** P2 — **✅ DONE (branch `core-005`, pending merge):** `NamedInput{filename, body: Path|Reader{reader,len}}` + `ShareRequest.input` (`transfer.rs`); `TempFile` RAII (0600-before-bytes, Drop cleanup — closes a pre-existing encrypt-error temp leak) converging path & reader through one `crypto::encrypt` seam (`self_hosted.rs`, crypto.rs/s3.rs untouched); full-tier key stays name-free; honest progress (upload total = staged size; unknown-len stream = step, never a fabricated %); path/reader byte-compat tests. Whole-branch reviewed (opus). 225 lib tests.

**Problem:** `ShareRequest` requires a filesystem path, which forces every non-file producer to invent its own temporary-file policy.

**Recommendation:** design a bounded input abstraction that carries a required display filename and streams bytes into the existing temp-encrypt/upload pipeline. Preserve the path implementation and avoid a generic async rewrite unless measurement requires it.

**Acceptance evidence:**

- Path and stream inputs produce byte-compatible containers.
- Full-tier object keys remain name-free.
- Temporary plaintext permissions and cleanup are tested.
- Progress totals handle both known and unknown input lengths honestly.

## CORE-006 — Specify the `dove-<kind>` helper wire protocol

**Priority:** P3

**Problem:** helper discovery exists but dispatch is intentionally unimplemented. Without a protocol, external backends cannot claim compatibility.

**Recommendation:** define a versioned, length-bounded protocol with capability negotiation; typed share/get/list/revoke/status requests; progress events; cancellation; stable error codes; and explicit secret fields. Prefer newline-delimited JSON or framed JSON only after documenting maximum sizes and stdout/stderr rules. Provide a conformance harness and reference no-op helper.

**Acceptance evidence:**

- Protocol version negotiation and capability mismatch are tested.
- Secret-bearing fields never appear in diagnostics.
- Malformed, oversized, slow, and crashing helpers fail within bounds.
- A conformance suite can be run outside the main repository.

## CORE-007 — Build-time page theming contract

**Priority:** HOLD — capture only; do not implement until product direction changes.

**Problem:** operators can customize only by replacing embedded HTML, which makes upgrades and security review brittle.

**Recommendation when resumed:** define one versioned build-time theme manifest shared by share and request pages. Limit it to brand mark, safe color/type tokens, operator identity, and approved copy slots. Generate self-contained assets with no remote scripts, fonts, analytics, or runtime code injection. Keep route logic, cryptography, focus management, PIN handling, and terminal states owned by dove and locked by contract tests.

**Why build-time:** a runtime theme service would add network observers and mutable code to pages holding fragment secrets. Build-time composition preserves auditability and Cloudflare/S3-style static delivery.

**Acceptance evidence before release:**

- One manifest renders both share and request pages in light/dark and narrow viewports.
- Invalid contrast, oversized assets, remote URLs, script content, and unknown schema versions fail the build.
- Network-call snapshots prove no new origins.
- Unfurler, PIN, expiry, limit, integrity, and explicit-action tests remain unchanged.

## CORE-008 — Stream or stage large browser request uploads

**Priority:** later; requires a separate browser compatibility design.

**Problem:** the current request page buffers the entire file and encrypted Blob in memory, making 512 MiB an optimistic ceiling on constrained devices.

**Recommendation:** evaluate incremental WebCrypto/container production into multipart upload or Origin Private File System staging. Preserve authenticated final-chunk semantics, retry boundaries, gate attempt limits, and the rule that no plaintext leaves the device. Do not raise the advertised cap until memory and compatibility tests justify it.

**Acceptance evidence:**

- Peak memory is bounded independently of file size.
- Retry never reuses an AES-GCM nonce with different plaintext.
- Completed objects remain byte-compatible with Rust decryption.
- Browser support and fallback behavior are explicitly documented.

## Explicitly deferred

- Multiple files per request, per-uploader inboxes, or shared request links with mutually visible objects.
- Push notifications and background polling.
- Hosted storage/control planes, accounts, credits, billing, organization policy, or desktop integration.
- Runtime page plugins or arbitrary operator JavaScript.
