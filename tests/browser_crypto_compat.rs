//! Browser → Rust byte-compat proof (the crux of the request-upload feature),
//! plus a drift guard so the proof covers the code that is ACTUALLY SERVED.
//!
//! The browser (dove-site `RequestSurface.astro`) encrypts an uploaded file with
//! WebCrypto before it leaves the device; the requester later opens it with Rust
//! `crypto::decrypt` / `crypto::decrypt_meta` (`dove requests get`). If those
//! bytes don't agree, the requester can never read what was uploaded.
//!
//! There are two copies of the browser crypto: the canonical module
//! `assets/request-crypto.mjs` (what the Node harness runs) and a hand-inlined
//! copy in the served page `assets/request.html` (built from the component's
//! `<script is:inline>`). Two tests keep them honest:
//!
//! 1. `browser_containers_and_meta_decrypt_in_rust` — the harness
//!    (`assets/byte-compat-harness.mjs`) runs the *module* on a fixed key +
//!    fixed plaintexts and writes `tests/fixtures/browser-crypto-fixture.json`;
//!    this test decrypts every case with `crypto::decrypt` / `crypto::decrypt_meta`.
//!    Proves the canonical module is byte-compatible with the requester.
//! 2. `served_page_crypto_matches_canonical_module` — asserts the four crypto
//!    functions embedded in the SERVED page are text-identical (modulo
//!    whitespace) to the canonical module. Editing only one copy fails this,
//!    so the byte-compat proof of (1) transfers to the served bytes.
//!
//! The fixture is committed, so (1) runs without Node; regenerate it after any
//! change to the browser crypto with `node assets/byte-compat-harness.mjs`.

use dove_core::crypto;
use dove_core::provision::gate::REQUEST_PAGE;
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
fn browser_containers_and_meta_decrypt_in_rust() {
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

    // Every chunked container the browser produced must decrypt to its original
    // plaintext under crypto::decrypt (same key, no PIN folding). The cases cover
    // a multi-chunk short tail, an empty input, and an exact chunk multiple.
    let cases = v["cases"].as_array().expect("cases array");
    assert!(cases.len() >= 3, "expected the three EOF-edge cases");
    for case in cases {
        let label = case["label"].as_str().unwrap_or("?");
        let container = hex_to_bytes(case["container_hex"].as_str().unwrap());
        let expected = hex_to_bytes(case["plaintext_hex"].as_str().unwrap());
        let mut out = Vec::new();
        crypto::decrypt(&key, &container[..], &mut out)
            .unwrap_or_else(|e| panic!("case '{label}' must decrypt with crypto::decrypt: {e}"));
        assert_eq!(out, expected, "case '{label}' plaintext mismatch");
    }

    // The filename meta blob (base64url) must decrypt to the browser's JSON under
    // crypto::decrypt_meta with the same raw fragment secret.
    let meta_blob = v["meta_blob_b64url"].as_str().unwrap();
    let meta_pt = crypto::decrypt_meta(&key, meta_blob)
        .expect("browser meta blob must decrypt with crypto::decrypt_meta");
    let meta_expected = v["meta_plaintext_utf8"].as_str().unwrap().as_bytes();
    assert_eq!(
        meta_pt, meta_expected,
        "decrypted meta must equal the browser's JSON"
    );
}

/// Strip all ASCII/Unicode whitespace so formatting/indentation differences
/// between the two copies don't matter, while any token-level difference does.
fn strip_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Extract a JS function body from `function <name>(` through its matching
/// closing brace (inclusive). Both copies define these with balanced braces and
/// no `{`/`}` inside strings or regexes, so brace counting is exact. The leading
/// `export ` / `async ` keywords sit before the needle and are excluded, so they
/// never affect the comparison.
fn extract_fn(src: &str, name: &str) -> String {
    let needle = format!("function {name}(");
    let start = src
        .find(&needle)
        .unwrap_or_else(|| panic!("function {name} not found"));
    let bytes = src.as_bytes();
    let mut i = start;
    while bytes[i] != b'{' {
        i += 1;
    }
    let mut depth = 0usize;
    loop {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return src[start..=i].to_string();
                }
            }
            _ => {}
        }
        i += 1;
        assert!(i < bytes.len(), "unbalanced braces extracting {name}");
    }
}

#[test]
fn served_page_crypto_matches_canonical_module() {
    // The canonical module the harness runs.
    let module_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("assets/request-crypto.mjs");
    let module = std::fs::read_to_string(&module_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", module_path.display()));

    // The served page (embedded via include_str! — the exact bytes the gate ships).
    let served = REQUEST_PAGE;

    // Every crypto function the requester relies on must be identical in both.
    for name in ["b64urlToBytes", "bytesToB64url", "encrypt", "encryptMeta"] {
        let a = strip_ws(&extract_fn(&module, name));
        let b = strip_ws(&extract_fn(served, name));
        assert_eq!(
            a, b,
            "served request.html and request-crypto.mjs disagree on `{name}`. \
             Edit BOTH copies together, then rebuild dove-site and copy \
             dist/share/request/index.html to assets/request.html.",
        );
    }
}
