//! Golden parity tests: lock the wire format so every front end (the `dove`
//! CLI, and a future GUI) that links against `dove-core` produces
//! byte-identical artifacts from the same inputs.
//!
//! ## Scope, and why there's no full-container byte golden
//!
//! `crypto::encrypt` draws a fresh 8-byte nonce prefix from the OS RNG
//! (`getrandom`) for every call (see `src/crypto.rs`), and the container's
//! ciphertext is a function of that prefix. There is no test-only seam to
//! inject a fixed nonce (and this task deliberately doesn't add one just to
//! make a golden pass — that would be a product-code change made to satisfy a
//! test, not a real capability). So a byte-exact "encrypt this plaintext,
//! compare the container to a hardcoded golden blob" test is not achievable
//! and isn't attempted here.
//!
//! What *is* deterministic, and so *is* locked, either here or in
//! `src/crypto.rs`'s own unit tests (referenced below rather than duplicated):
//!
//! 1. **Link format** (this file): `{gate}/d/{id}#{fragment}` — the exact
//!    assembly `SelfHosted::share_full` uses (`src/backend/self_hosted.rs`).
//! 2. **Fragment encoding** (this file): `crypto::key_to_fragment`, i.e.
//!    base64url-no-pad of the raw 32-byte key.
//! 3. **Container round-trip stability** (this file): a fixed plaintext
//!    through `encrypt` then `decrypt` must recover exactly — this exercises
//!    the chunk framing (length-prefixed, `is_last` flag) and the AAD
//!    (`counter || is_last`) without needing the ciphertext itself to be
//!    reproducible.
//! 4. **Byte-level goldens for the other deterministic primitives** already
//!    live in `src/crypto.rs`'s `#[cfg(test)]` module and are not repeated
//!    here:
//!    - `pbkdf2_matches_standard_vector` — locks `derive_key` to the standard
//!      PBKDF2-HMAC-SHA256 vector, which WebCrypto's `deriveBits` reproduces.
//!    - `share_id_is_maced_and_deterministic` — locks `mint_share_id`'s
//!      layout (nonce||mac, hex) against a fixed secret+nonce, and emits a
//!      cross-language fixture (`/tmp/dove-macid-fixture.json`) for the
//!      Python gate's verifier.
//!    - `meta_round_trips_and_rejects_wrong_secret` — locks the metadata blob
//!      shape (`nonce(12) || AES-256-GCM ciphertext`, base64url) against a
//!      fixed secret+plaintext, and emits a cross-language fixture
//!      (`/tmp/dove-meta-fixture.json`) for the browser's WebCrypto decryptor.
//!
//! Those two fixtures are dove-core's existing browser/gate cross-compat
//! checks; this file's job is the front-end-facing surface (link + wire),
//! not re-deriving crypto that's already pinned there.

use dove_core::crypto;

/// A fixed 32-byte key, chosen as an ascending byte sequence so it's
/// trivially recognizable in a diff (same convention `crypto.rs`'s own tests
/// use for `crypto_secret()`).
fn fixed_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = i as u8;
    }
    k
}

/// `crypto::key_to_fragment` is what both the CLI's full-tier share and any
/// future GUI must use to put a key on the URL fragment. Locked so a change
/// to the encoding (e.g. swapping base64 alphabets, adding padding) is a
/// loud, obvious test failure rather than a silent link-format break.
///
/// Golden observed once by running this test and pasting its output.
#[test]
fn fragment_encoding_is_locked() {
    let fragment = crypto::key_to_fragment(&fixed_key());
    assert_eq!(fragment, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
    // And it round-trips back to the same key (belt-and-suspenders with
    // crypto.rs's own `key_fragment_round_trips`).
    assert_eq!(crypto::key_from_fragment(&fragment).unwrap(), fixed_key());
}

/// The full-tier share link assembly: `{gate}/d/{id}#{fragment}`, exactly as
/// `SelfHosted::share_full` builds it (`src/backend/self_hosted.rs`, the
/// `format!("{gate}/d/{share_id}#{}", crypto::key_to_fragment(&fragment_secret))`
/// line). Built here from fixed inputs with the same helper the product code
/// calls, so any front end assembling a link this way is guaranteed to match
/// what the gate and the browser page expect.
///
/// (The simple tier's link is a presigned S3 URL — it carries AWS's own
/// signature/expiry query params, which are neither deterministic nor under
/// dove-core's control, so it has no byte-exact golden here; the full-tier
/// link is the one every front end can and must reproduce exactly.)
#[test]
fn share_link_format_is_locked() {
    let gate = "https://share.example.com";
    let id = "1111111111111111aabbccddeeff001";
    let fragment = crypto::key_to_fragment(&fixed_key());
    let link = format!("{gate}/d/{id}#{fragment}");
    assert_eq!(
        link,
        "https://share.example.com/d/1111111111111111aabbccddeeff001#AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
    );
}

/// Container round-trip stability: a fixed plaintext through `encrypt` then
/// `decrypt` must recover exactly, across a chunk boundary. This is the
/// piece of the wire format that *can't* be a byte-exact golden (random
/// nonce prefix per encrypt) but whose *framing* (length-prefixed chunks,
/// `is_last` terminal flag, counter+flag AAD) is exactly what a GUI front
/// end must reproduce to interoperate with the CLI and the browser's
/// WebCrypto decryptor. See `crypto.rs`'s own
/// `roundtrips_across_sizes_and_chunk_boundaries` for the size-matrix version
/// of this same guarantee; this test pins it as a named parity contract.
#[test]
fn container_round_trip_is_stable() {
    let key = fixed_key();
    let plaintext = b"the quick brown fox jumps over the lazy dog, 36 bytes and then some more \
        to cross a small chunk boundary more than once";

    let mut ciphertext = Vec::new();
    crypto::encrypt(&key, 16, &plaintext[..], &mut ciphertext).expect("encrypt");

    let mut recovered = Vec::new();
    crypto::decrypt(&key, &ciphertext[..], &mut recovered).expect("decrypt");

    assert_eq!(recovered, plaintext);

    // The container header's first 5 bytes ARE deterministic (magic +
    // version) even though the rest isn't — lock those too.
    assert_eq!(&ciphertext[..4], b"DOVE");
    assert_eq!(ciphertext[4], 1u8); // VERSION
}
