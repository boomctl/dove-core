//! CORE-005 acceptance #1: a `Path` input and an equivalent `Reader` input
//! must produce containers that decrypt to the same plaintext —
//! "byte-compatible" in the sense `tests/parity.rs`'s header defines it, NOT
//! byte-identical containers. `crypto::encrypt` draws a fresh random 8-byte
//! nonce prefix from the OS RNG on every call (`src/crypto.rs`'s header), so
//! two independent encryptions of the *same* plaintext are never byte-equal
//! even for the same input kind, let alone across kinds — the honest claim
//! is "decrypts to the same bytes", not "produces the same container".
//!
//! This exercises the exact resolution the convergence point in
//! `SelfHosted::open_input_reader` (`src/backend/self_hosted.rs`) performs
//! for each `InputBody` variant — a `Path` opens a `File`, a `Reader` is
//! passed straight through — reproduced here directly against the public
//! `dove_core::crypto` API, since that resolver is private to the backend
//! module. (`self_hosted.rs`'s own test module additionally proves the
//! resolver itself, `open_input_reader`, treats both kinds identically —
//! see `open_input_reader_resolves_path_and_reader_to_equivalent_byte_sources`.)

use dove_core::crypto;
use std::fs::File;
use std::io::Cursor;

fn write_temp_file(data: &[u8], label: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "dove-core-bytecompat-{label}-{}-{:?}.tmp",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(&path, data).unwrap_or_else(|e| panic!("writing {label} fixture: {e}"));
    path
}

/// Encrypt-then-decrypt the same plaintext once via a `Path`-shaped input
/// (`File::open`, mirroring `open_input_reader`'s `InputBody::Path` arm) and
/// once via a `Reader`-shaped input (a `Cursor`, mirroring the `Reader` arm),
/// across sizes that cross the chunk boundary in different ways — sub-chunk,
/// exactly one chunk (the EOF-on-exact-multiple edge case `crypto.rs`'s
/// `read_full`/`is_last` logic has to get right), multi-chunk with a partial
/// tail, and empty.
#[test]
fn path_and_reader_inputs_decrypt_to_identical_plaintext_across_sizes() {
    let key = crypto::gen_key();

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("sub-chunk", vec![0xABu8; 10]),
        ("exact-one-chunk", vec![0xCDu8; crypto::DEFAULT_CHUNK]),
        (
            "multi-chunk-partial-tail",
            vec![0xEFu8; crypto::DEFAULT_CHUNK * 2 + 137],
        ),
    ];

    for (label, data) in cases {
        let path = write_temp_file(&data, label);

        // Path input: `File::open`, exactly what `open_input_reader` does
        // for `InputBody::Path`.
        let file = File::open(&path).unwrap_or_else(|e| panic!("{label}: open temp file: {e}"));
        let mut path_ct = Vec::new();
        crypto::encrypt(&key, crypto::DEFAULT_CHUNK, file, &mut path_ct)
            .unwrap_or_else(|e| panic!("{label}: encrypt via path input: {e}"));
        let _ = std::fs::remove_file(&path);

        // Reader input: a `Cursor`, exactly what `open_input_reader` hands
        // through unchanged for `InputBody::Reader`.
        let mut reader_ct = Vec::new();
        crypto::encrypt(
            &key,
            crypto::DEFAULT_CHUNK,
            Cursor::new(data.clone()),
            &mut reader_ct,
        )
        .unwrap_or_else(|e| panic!("{label}: encrypt via reader input: {e}"));

        // NOT asserted byte-equal: independent random nonce prefixes make
        // that impossible even for identical plaintext (see module doc).
        // What must agree is what each container decrypts to.
        let mut path_pt = Vec::new();
        crypto::decrypt(&key, &path_ct[..], &mut path_pt)
            .unwrap_or_else(|e| panic!("{label}: decrypt path container: {e}"));
        let mut reader_pt = Vec::new();
        crypto::decrypt(&key, &reader_ct[..], &mut reader_pt)
            .unwrap_or_else(|e| panic!("{label}: decrypt reader container: {e}"));

        assert_eq!(path_pt, data, "{label}: path input round trip mismatch");
        assert_eq!(reader_pt, data, "{label}: reader input round trip mismatch");
        assert_eq!(
            path_pt, reader_pt,
            "{label}: path and reader inputs must decrypt to the same plaintext"
        );
    }
}
