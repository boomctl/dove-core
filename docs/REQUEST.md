# dove request — shipped implementation reference

**Status:** describes what ships in the current source and tests, not a design
proposal. Where a genuinely future choice is mentioned it is fenced in the final
section. Reconciled against source per `docs/BUILD_LIST.md` **CORE-000**.
**Depends on:** the crypto, gate, backend registry, and scoped-key model in
[DESIGN.md](DESIGN.md).

## What it is

A **file request** is `share` run backwards: the link's creator is the eventual
*receiver*. You mint a link (`<gate>/r/<id>#<fragment>`) and a PIN, delivered out
of band. The other person opens it, sees who's asking and why, picks a file, and
their browser **encrypts it on their device** before any byte leaves it, then
uploads the ciphertext. Only you can decrypt it. The gate holds ciphertext and
enforces how-many/how-long/PIN — it never sees the key, the filename, or the
content.

## The container is share's, reused

The uploader's browser writes the exact chunked AES-256-GCM container
`crypto::encrypt` produces (`"DOVE"` header, per-file nonce prefix, per-chunk
counter, counter + terminal flag as AAD), and `dove requests get` decrypts it
with the identical `crypto::decrypt` path `dove get` uses. Byte-compatibility of
the browser encryptor with the Rust decryptor is locked by
`tests/browser_crypto_compat.rs` (a Node-produced fixture the Rust side decrypts,
plus a drift test asserting the served page's inline crypto equals the canonical
module). No new crypto, both directions.

## Crypto model — the request PIN is NOT an encryption factor

This is the one place a request differs from a share, deliberately:

- **Share:** the content key is `derive_key(PIN, fragment_secret)` — the PIN is
  folded into the key (PBKDF2), so ciphertext past the gate still resists offline
  PIN brute force.
- **Request:** the content key is the **raw `fragment_secret`**
  (`key_from_fragment`). The PIN is **only** the gate's upload-authorization
  factor (`pin_hash` in the row, checked at `/verify` and `/up`). It is not
  folded into any key.

Why: the requester's local ledger keeps only `{id, fragment, description}` — no
PIN — so `collect_request` must decrypt with the fragment alone. The E2E property
still holds: the fragment rides the URL fragment and never reaches the gate. The
trust blob and the filename blob are both `encrypt_meta(fragment_secret, …)`, the
same as a share's metadata.

## The gate routes

Alongside the share routes (`/d`, `/meta`, `/dl`), MAC-gated on `<id>` before any
DynamoDB/S3 touch (`meta`, `verify`, `dl`, `rmeta`, `up`, `done`):

- **`GET /r/<id>`** — serve the upload page (`request.html`), origin injected for
  `__OGBASE__`. Static, cache-friendly, no side effect — like `/d`. Not MAC-gated
  (the page is share-agnostic; the id is read client-side).
- **`GET /rmeta/<id>`** — the request's policy + state as JSON, free. Returns the
  encrypted `meta` (from/message/desc), `expires_at`, `uploads_remaining`,
  `pin_required`, `locked`, `max_upload` (the gate's `MAX_UPLOAD`, 512 MiB —
  so the page's client-side size preflight reads the cap instead of a copy
  that could drift), and a computed `status` — `waiting` | `received`
  (with `name_meta` + `size`) | `failed` (with a `reason`). Status order:
  received → locked → rate-limited → expired → waiting. Read by both the upload
  page and `dove requests`.
- **`GET /verify/<id>?pin=`** — PIN pre-check, rate-limited, no side effect on the
  upload. Kind-aware: for a request it checks `uploads_remaining` and
  not-yet-received; the share path (kind absent) is unchanged.
- **`GET /up/<id>?pin=`** — after the PIN check, atomically increments
  `upload_attempts` (past its ceiling → `429 rate-limited`), verifies budget +
  unexpired + not-yet-received, and returns a **presigned S3 POST policy**
  (`generate_presigned_post`) as JSON `{url, fields, key}` for the **gate-chosen**
  key `req/<id>`, with a `content-length-range` condition capping the upload at
  **512 MiB**. It does **not** decrement the budget (so a failed upload can be
  retried up to the `upload_attempts` ceiling).
- **`POST /done/<id>?pin=`** — the browser calls this after a successful S3 POST,
  with the encrypted filename blob in the body. The gate `head_object`s
  `req/<id>` (confirming the upload landed), then atomically sets `s3_key`,
  `size`, `upload_meta`, `received_at` and decrements `uploads_remaining` under
  `attribute_not_exists(s3_key)` — idempotent, and it never records a
  fulfilment the object doesn't back. This is where the budget is spent and
  `status` flips to `received`.

(The gate dispatches by path, not HTTP method; the methods above are what the
page and CLI use.)

## The request row (DynamoDB) and rate limiting

```
id, kind=request, uploads_remaining, uploads_total, expires_at,
pin_hash (optional), pin_attempts, upload_attempts,
meta (encrypted from/message/desc trust blob),
# set on fulfilment by /done:
s3_key (= req/<id>), size, upload_meta (encrypted filename blob), received_at
```

Two counters, both keyed to the request's s3 key (its id), both race-safe
conditional writes:

- **`pin_attempts`** — the share PIN lockout, reused: each wrong PIN at `/verify`
  or `/up` increments it; at `MAX_PIN_ATTEMPTS` (5) the request is **locked**.
- **`upload_attempts`** — each `/up` handout increments it; past
  `MAX_UPLOAD_ATTEMPTS` (10) `/up` refuses even with a correct PIN, so a leaked
  link with a known PIN can't hammer the upload forever (**rate-limited**).

`status`/`reason` surfaced by `/rmeta` (and rendered by the CLI): `locked`,
`rate-limited`, `expired` (window closed, no upload), `revoked` (the
requester closed it early — see below), `received` (a completed upload),
`waiting` (open, untouched).

## The requester side (dove-core + CLI)

- **`dove request "<what you need>" --from --message --pin --expires --uploads`**
  → `SelfHosted::create_request`: mint a MAC'd id (`crypto::new_share_id`),
  generate the fragment key, write the request row with the **scoped IAM key**
  (`dynamodb:PutItem`, no operator profile), record `{id, fragment, description,
  created_at}` in a **local request ledger**, and return the link
  `<gate>/r/<id>#<fragment>`. `--from`/`--message` are the trust data, encrypted
  in the fragment, server-blind. Requires the full tier.
- **`dove requests`** → for each ledger entry, `request_status` calls `/rmeta` and
  renders the live state (*waiting* · *received (name · size)* · *failed ·
  reason*). A live pull, not a poll; dove keeps no fulfilment state of its own.
  One unreachable row degrades to a single "unreachable" line, never blanking the
  list.
- **`dove requests get <id>`** → `collect_request`: `/rmeta` confirms `received`
  and yields the encrypted filename; the object is fetched from S3 with the
  scoped key (`store.presign_get("req/<id>")` + fetch), decrypted with the stored
  fragment, and saved under the real filename.
- **`SelfHosted::revoke_request(id, delete_object, progress)`** (CORE-003) —
  close a request before it's fulfilled or expires. See "Revocation" below.
  The `dove requests revoke` CLI command that wraps this is a later item
  (`dove`'s build list, DOVE-003), not shipped here.

The **local request ledger** (`~/.config/dove/requests.json`, honoring
`XDG_CONFIG_HOME`) is chmod **0600** because, unlike the share ledger, it stores
the `fragment` — the decryption key — and it is the requester's only durable copy
of it (the link, which also carries the fragment, is handed to the other party).

## Revocation (CORE-003)

`revoke_request` is a **scoped-key row update + optional object delete** —
not a new gate route, and it needs no fragment secret (the requester already
holds the scoped IAM key and the MAC'd id, exactly what `create_request`
needed to write the row in the first place):

1. **Close the policy.** A conditional DynamoDB `update-item`
   (`SET revoked = if_not_exists(revoked, :ts)`, gated on
   `attribute_exists(id) AND kind = :kind`) sets a `revoked` timestamp on the
   row, using the same scoped-key env-cred pattern as `put_request_item`. The
   condition never inspects `uploads_remaining`/`expires_at`/`s3_key`, so
   revoking a `waiting`, `received`, `failed` (locked/rate-limited/expired),
   or already-`revoked` row all take the identical, successful path —
   idempotent by construction. It rejects an id the gate never minted (or a
   share id that landed in the same table) with `Error::NotFound` rather than
   silently upserting a bogus row (DynamoDB's `update-item` upserts by
   default without that condition).
2. **Optionally delete the object.** Only when the caller passes
   `delete_object: true` does `revoke_request` also delete `req/<id>` from
   S3 (the scoped user already has `s3:DeleteObject`) — an explicit, separate
   choice, never the default, since a `waiting` request has nothing to
   delete and a `received` one may still be wanted.
3. **Fixed order, safe retry.** The row update always runs before the
   optional delete, never the reverse. If the row update fails, nothing
   changed and no delete was attempted — retry the whole call. If the row
   update succeeds but the delete fails, the policy is already closed (no
   further upload can land) and the only remaining work is the delete, which
   a retry with `delete_object: true` picks back up; a typed `Error::Aws`
   names exactly that state.
4. **Local-ledger deletion stays out of this primitive.** `revoke_request`
   never calls `request_ledger::remove` — dropping the local record is the
   caller's separate concern (the future `dove requests revoke` CLI).

The gate's role is just recognizing the `revoked` attribute it never wrote:
`/up` and `/done` both refuse once it's set (`{"error": "revoked"}`, 410),
and `/rmeta` folds it into status computation as `status: "failed", reason:
"revoked"` — ranked above `locked`/`rate-limited`/`expired`/`waiting` (the
requester closed it on purpose, so it outranks whatever the counters/clock
say) but below `received` (revoking a fulfilled request doesn't erase what
already arrived, and `/done` stays idempotent for a retried/duplicate call
even after a post-receipt revoke).

## One file per request (v1)

A request completes after one file: `uploads_remaining`/`uploads_total` are 1,
and `received` is terminal (`/up` refuses once `s3_key` is set). Multi-file is
out of scope (see below): sharing one key across uploaders would let them read
each other's uploads, so it needs its own key handling.

`SelfHosted::create_request` (`src/backend/self_hosted.rs`) enforces this at the
core boundary: `crate::policy::validate_uploads` (`src/policy.rs`) rejects any
`CreateRequest.uploads != 1` with a typed `Error::Config`, before any DynamoDB
call, so a caller can't ask for a budget the object/state model doesn't back.
The same module's `validate_pin` rejects a `pin` that isn't 4-6 ASCII digits —
the shape `assets/request.html`/`assets/share.html` enforce with
`pattern="[0-9]{4,6}"` — for both `create_request` and `share`/`share_full`, so
a Rust-minted PIN and a browser-typed PIN always agree on what's valid. `None`
(no PIN) is always accepted by both.

## The browser page

`assets/request.html` (built from dove-site's `RequestSurface`, embedded in the
gate via `include_str!` and shipped in the Lambda zip). Self-contained (inline
CSS + `is:inline` JS). It reads the fragment key, calls `/rmeta` and decrypts the
trust blob to show who's asking + why, takes the PIN (`/verify`), then on the
explicit "Encrypt & send" click encrypts the chosen file into the container,
`GET /up`, POSTs the ciphertext to the returned presigned S3 POST, and `POST
/done` with the encrypted filename. Nothing uploads on page open or PIN check.
Its unfurl uses a distinct `og-request.png` card so a request link previews
differently from a share.

**Client-side size preflight (CORE-002):** before `arrayBuffer`/encryption or
requesting an upload grant, the page compares the chosen file's size against
`max_upload` from `/rmeta` (checked both at file selection and again right
before the `/up` request). An oversized file never reaches `arrayBuffer`,
`/up`, S3, or `/done`, is never counted against `upload_attempts`, and shows an
accessible (`role="alert"`) error naming the exact cap before returning focus
to the file control. The S3 presigned POST's `content-length-range` stays as
defense in depth for anything that bypasses the browser check. The decision
itself is the pure comparison `exceedsUploadCap(size, maxUpload)`, kept in
`assets/request-crypto.mjs` (and mirrored, non-exported, in the page) outside
`encrypt`/`encryptMeta`/`b64urlToBytes`/`bytesToB64url` so it can't affect the
drift test; its cap-1/cap/cap+1 boundary is exercised by
`assets/byte-compat-harness.mjs` and asserted in `tests/browser_crypto_compat.rs`.

## Provisioning

The only infra beyond a share: the gate role gains `s3:PutObject` (to presign the
upload), the bucket CORS allows cross-origin `POST` (the browser uploads directly
to S3), and CloudFront serves + caches `/r/*` and allows `POST` on the default
behavior (so `POST /done` reaches the gate). The scoped signing user's policy
(`share_policy_full`) also grants `dynamodb:UpdateItem` alongside `PutItem`
(CORE-003), so `revoke_request` marks a row revoked with the same scoped key
`create_request` used to write it — never the operator's credentials. All
applied idempotently by `dove provision full`; the reuse path merges these
into an existing distribution without disturbing its custom domain/cert.

## Source-link audit (contract-locking tests)

- `tests/browser_crypto_compat.rs` — browser→Rust container + meta byte-compat;
  served-page-equals-module drift guard.
- `assets/test_gate.py` — MAC gating (forged id → 403), `/rmeta` status
  computation (including revoked's priority over waiting/locked/rate-limited/
  expired, and losing to received), `/up` rate-limit ceiling + presigned POST
  + revoked refusal, `/done` head-object + idempotent finalize + revoked
  refusal (and idempotent success for a revoked-after-received row),
  kind-aware `/verify`.
- `src/backend/self_hosted.rs` tests — `request_item_json_*` (row wire shape),
  `request_link_format_is_locked` (link golden), `rmeta_to_status_*` (JSON →
  state, including the revoked→`Failed{reason:"revoked"}` mapping),
  `revoke_update_*` (the revoke `update-item` wire shape, its
  state-independent condition, and its `if_not_exists` idempotence),
  `revoke_request_requires_full_tier`.
- `src/provision/mod.rs` tests —
  `share_policy_full_adds_dynamodb_putitem_and_updateitem_scoped_to_the_table`.
- `src/request_ledger.rs` tests — record/all/get/remove round-trip and the 0600
  permission.
- `src/provision/cloudfront.rs` tests — `merge_request_behaviors` preserves the
  alias + cert while adding POST and `/r/*`.

## Genuinely future (not shipped)

- **Multiple files per request**, per-uploader inboxes, or shared request links
  with mutually visible objects (`BUILD_LIST.md` deferred; needs its own key
  handling).
- **Streaming / resumable** browser uploads to raise the 512 MiB ceiling on
  constrained devices (`BUILD_LIST.md` CORE-008).
- **`dove requests revoke`**, the CLI command wrapping `revoke_request` (the
  `dove` build list's DOVE-003) — the core primitive shipped here, the
  command doesn't yet.
- Push/background notification of fulfilment — the CLI is on-demand pull only.
