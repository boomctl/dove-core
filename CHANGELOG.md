# Changelog

All notable changes to `dove-core` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
[Semantic Versioning](https://semver.org/).

## [0.1.1] - 2026-08-29

### Documentation
- A real README — badges, `cargo add` install, a runnable usage example, and a
  module tour — plus the standard OSS files (CONTRIBUTING, SECURITY,
  CODE_OF_CONDUCT, issue/PR templates, CI). No code or API changes.

## [0.1.0] - 2026-08-29

The shared library extracted from the dove CLI.

### Added — crypto engine
- Chunked **AES-256-GCM** container (`crypto.rs`): `"DOVE"` header, an 8-byte
  random nonce prefix, and per-chunk `nonce_prefix ‖ counter` nonces, with the
  counter and the terminal-chunk flag folded in as AAD — reordering,
  truncating, or flipping the last-chunk flag all fail authentication.
- **WebCrypto byte-compatible**: the same container bytes decrypt whether
  produced by this crate or by a browser's WebCrypto implementation, proven by
  a byte-compat harness and golden fixtures (`tests/browser_crypto_compat.rs`,
  `tests/parity.rs`, `assets/byte-compat-harness.mjs`).
- **PBKDF2-HMAC-SHA256** PIN derivation folding a PIN into the content key,
  and **MAC'd ids** (`hex(nonce ‖ HMAC-SHA256(secret, nonce))`) so a forged or
  guessed share/request id is rejected before any storage lookup.
- Encrypted metadata blobs (`encrypt_meta`/decrypt) for the sender's
  from/message trust text — server-blind, same construction WebCrypto
  reproduces byte-for-byte.

### Added — transfer seam
- The [`Transfer`](src/transfer.rs) trait (`share`, `get`, `list`, `revoke`,
  `status`) — the seam every backend implements, so a caller drives a share
  without knowing which backend is behind it.
- `SelfHosted`, the built-in backend: S3 storage plus the access-gate
  transfer, implementing `Transfer` end to end.
- A plugin-aware backend factory, [`resolve`](src/factory.rs): `kind:
  self-hosted` resolves to the built-in backend; any other `kind` is
  discovered as a signed `dove-<kind>` helper binary in the plugins directory
  and dispatched as a subprocess, or fails with a legible error naming what to
  install. The wire protocol to an external helper is left for when the first
  one ships — this release wires discovery and the missing-plugin error path.

### Added — config
- The backend [registry](src/config.rs): named backends with a pointer to the
  active one, replacing a single hardcoded config. A pre-registry
  `config.toml` (bare `bucket`/`region`/… fields) is transparently migrated
  into a `"default"` self-hosted backend on first load.

### Added — provisioning
- [`provision_simple`](src/provision/mod.rs) stands up a private,
  all-public-access-blocked S3 bucket with an auto-delete lifecycle rule and a
  least-privilege scoped IAM user.
- `provision_full` adds the gated tier: a DynamoDB policy table, the access
  gate (Lambda + API Gateway), a CloudFront distribution, the cost
  circuit-breaker, and the SSM-held MAC secret (`provision/apigw.rs`,
  `provision/breaker.rs`, `provision/cloudfront.rs`, `provision/domain.rs`,
  `provision/gate.rs`).
- Every provisioning function reports progress through the `Progress`
  callback and does no terminal I/O of its own — prompts and confirmation stay
  with the caller.

### Added — errors and progress
- A typed [`Error`](src/error.rs) enum (`thiserror`) with categories a caller
  can act on (`NotFound`, `Gone`, `PinRequired`, `Locked`, `Integrity`,
  `Aws`, `Network`, `Config`, `Other`) instead of an opaque error string.
- The [`Progress`](src/progress.rs) trait (`step`, `done`, `field`, `bytes`)
  as the only way this crate reports what it's doing — enforced by
  `tests/no_io.rs`, which greps the source tree for `println!`/`eprintln!`/
  `print!`/`std::io::stdin` and fails the build if any turn up.

### Added — file requests
- `CreateRequest`/`RequestInfo`/`RequestStatus`/`NewRequest` ([`request.rs`](src/request.rs))
  model a `dove request`: the PIN-gated ask for someone else to upload a file
  to you — `share` run backwards, reusing the identical encrypted container
  and metadata format in the other direction.
- `SelfHosted::create_request` mints the request (id, fragment key, gate
  policy row); `SelfHosted::request_status` reads live state (`Waiting` /
  `Received { name, size }` / `Failed { reason }`) from the gate;
  `SelfHosted::collect_request` fetches and decrypts a completed upload.
- A local [request ledger](src/request_ledger.rs) mapping request ids to their
  fragment key and description, so a caller can list and poll its own open
  requests without the gate ever holding that mapping.
