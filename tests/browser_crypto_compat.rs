//! Browser → Rust byte-compat proof (the crux of the request-upload feature).
//!
//! The browser (dove-site `RequestSurface.astro`) encrypts an uploaded file with
//! WebCrypto before it leaves the device; the requester later opens it with Rust
//! `crypto::decrypt` / `crypto::decrypt_meta` (`dove requests get`). If those
//! bytes don't agree, the requester can never read what was uploaded.
//!
//! `assets/byte-compat-harness.mjs` runs the *same* browser encrypt code
//! (`assets/request-crypto.mjs`, which the page inlines) on a fixed key + fixed
//! plaintext under Node's WebCrypto and writes
//! `tests/fixtures/browser-crypto-fixture.json`. This test decrypts that fixture
//! with the exact functions the requester uses and asserts the round-trip. The
//! fixture is committed, so this runs without Node; regenerate it after any
//! change to the browser crypto with `node assets/byte-compat-harness.mjs`.

use dove_core::crypto;
use std::path::PathBuf;

fn hex_to_bytes(s: &str) -> Vec<u8> {
    assert!(
        s.len().is_multiple_of(2),
        "hex string must have even length"
    );
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

#[test]
fn browser_container_and_meta_decrypt_in_rust() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/browser-crypto-fixture.json");
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "read {}: {e}\nRegenerate it with: node assets/byte-compat-harness.mjs",
            path.display()
        )
    });
    let v: serde_json::Value = serde_json::from_str(&raw).expect("fixture is JSON");

    let key: [u8; 32] = hex_to_bytes(v["key_hex"].as_str().unwrap())
        .try_into()
        .expect("32-byte key");

    // 1) The chunked container the browser produced must decrypt to the original
    //    plaintext under crypto::decrypt (same key, no PIN folding).
    let container = hex_to_bytes(v["container_hex"].as_str().unwrap());
    let expected = hex_to_bytes(v["plaintext_hex"].as_str().unwrap());
    let mut out = Vec::new();
    crypto::decrypt(&key, &container[..], &mut out)
        .expect("browser container must decrypt with crypto::decrypt");
    assert_eq!(
        out, expected,
        "decrypted plaintext must equal the browser's input"
    );

    // 2) The filename meta blob (base64url) must decrypt to the browser's JSON
    //    under crypto::decrypt_meta with the same raw fragment secret.
    let meta_blob = v["meta_blob_b64url"].as_str().unwrap();
    let meta_pt = crypto::decrypt_meta(&key, meta_blob)
        .expect("browser meta blob must decrypt with crypto::decrypt_meta");
    let meta_expected = v["meta_plaintext_utf8"].as_str().unwrap().as_bytes();
    assert_eq!(
        meta_pt, meta_expected,
        "decrypted meta must equal the browser's JSON"
    );
}
