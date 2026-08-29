// dove browser encrypt — the exact inverse of assets/share.html's
// `decrypt`/`decryptMeta`, and byte-identical to Rust `crypto::{encrypt,encrypt_meta}`
// (src/crypto.rs). The requester's `dove requests get` (Rust `crypto::decrypt` /
// `crypto::decrypt_meta`) opens what this produces, so the bytes MUST match.
//
// This module runs unchanged under Node — `globalThis.crypto.subtle` there IS
// WebCrypto, the same API the browser uses. The byte-compat harness
// (byte-compat-harness.mjs) imports it to emit a fixture that dove-core's Rust
// test (tests/browser_crypto_compat.rs) decrypts. The request page
// (dove-site RequestSurface.astro) inlines a byte-identical copy of `encrypt`,
// `encryptMeta`, `b64urlToBytes`, and `bytesToB64url`; keep the two in sync.

const MAGIC = [0x44, 0x4f, 0x56, 0x45]; // "DOVE"
const VERSION = 1;
// Default plaintext block size (1 MiB) — matches Rust `crypto::DEFAULT_CHUNK`.
// The header records whatever size is used, and the decryptor reads any size.
export const DEFAULT_CHUNK = 1 << 20;

// base64url (no padding) → bytes. Mirrors share.html's b64urlToBytes.
export function b64urlToBytes(s) {
  let b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4) b64 += '=';
  const bin = atob(b64);
  const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u;
}

// bytes → base64url (no padding). The inverse of b64urlToBytes; used for the
// meta blob, matching Rust's URL_SAFE_NO_PAD encoding.
export function bytesToB64url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// Encrypt `data` (Uint8Array or ArrayBuffer) into the chunked AES-256-GCM DOVE
// container. Byte-for-byte the format Rust `crypto::encrypt` writes and
// share.html's `decrypt` reads:
//   header:  "DOVE"(4) | version=1(u8) | nonce_prefix(8 random) | chunk_size(u32 BE)
//   chunk:   is_last(u8) | ct_len(u32 BE) | ciphertext(ct_len)   (repeated)
// Per chunk: nonce = prefix(8) || counter(u32 BE); AAD = counter(u32 BE) || is_last(u8);
// ciphertext = AES-256-GCM(key, nonce, block, aad) with the 16-byte tag appended
// (so ct_len = block_len + 16). Mirrors Rust's short-read loop exactly: a short
// (incl. empty) block ends the stream, so an empty input is one empty is_last
// chunk and a size that's an exact multiple of chunk_size gets a trailing empty
// is_last chunk.
export async function encrypt(data, keyBytes, chunkSize = DEFAULT_CHUNK, onProgress) {
  const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
  const pt = data instanceof Uint8Array ? data : new Uint8Array(data);
  const total = pt.length;

  const header = new Uint8Array(17);
  header.set(MAGIC, 0);
  header[4] = VERSION;
  const prefix = new Uint8Array(8);
  crypto.getRandomValues(prefix);
  header.set(prefix, 5);
  new DataView(header.buffer).setUint32(13, chunkSize, false);

  const parts = [header];
  let counter = 0;
  let offset = 0;
  for (;;) {
    const end = Math.min(offset + chunkSize, total);
    const block = pt.subarray(offset, end);
    const n = block.length;
    const isLast = n < chunkSize; // a short (incl. empty) read means EOF

    const nonce = new Uint8Array(12);
    nonce.set(prefix, 0);
    new DataView(nonce.buffer).setUint32(8, counter, false);
    const aad = new Uint8Array(5);
    new DataView(aad.buffer).setUint32(0, counter, false);
    aad[4] = isLast ? 1 : 0;

    const ctBuf = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad },
      key,
      block,
    );
    const ct = new Uint8Array(ctBuf);
    const frame = new Uint8Array(5);
    frame[0] = isLast ? 1 : 0;
    new DataView(frame.buffer).setUint32(1, ct.length, false);
    parts.push(frame, ct);

    offset += n;
    if (onProgress) onProgress(total ? offset / total : 1);
    if (isLast) break;
    counter += 1;
  }
  return new Blob(parts);
}

// Encrypt a metadata blob (e.g. `{"name": "..."}`) exactly as Rust
// `crypto::encrypt_meta` and the inverse of share.html's `decryptMeta`:
//   meta_key = SHA-256(secret(32) || utf8("dove-meta-v1"))
//   blob     = nonce(12 random) || AES-256-GCM(meta_key, plaintext, no-aad)
//   output   = base64url-nopad(blob)
export async function encryptMeta(plaintextBytes, secretBytes) {
  const label = new TextEncoder().encode('dove-meta-v1');
  const material = new Uint8Array(secretBytes.length + label.length);
  material.set(secretBytes, 0);
  material.set(label, secretBytes.length);
  const mkRaw = await crypto.subtle.digest('SHA-256', material);
  const mk = await crypto.subtle.importKey('raw', mkRaw, 'AES-GCM', false, ['encrypt']);
  const nonce = new Uint8Array(12);
  crypto.getRandomValues(nonce);
  const ctBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, mk, plaintextBytes);
  const ct = new Uint8Array(ctBuf);
  const blob = new Uint8Array(12 + ct.length);
  blob.set(nonce, 0);
  blob.set(ct, 12);
  return bytesToB64url(blob);
}

// Pure boundary check for the request page's client-side size preflight
// (BUILD_LIST CORE-002): does `size` exceed `maxUpload`? Deliberately kept out
// of encrypt/encryptMeta/b64urlToBytes/bytesToB64url above so it never affects
// dove-core's drift test (tests/browser_crypto_compat.rs), which pins only
// those four. The request page (dove-site RequestSurface.astro) keeps a
// text-identical, non-exported copy of this function; keep both in sync. The
// boundary (cap-1 allowed, cap allowed, cap+1 rejected) is exercised by
// assets/byte-compat-harness.mjs and asserted in
// tests/browser_crypto_compat.rs so it's tested, not just eyeballed.
export function exceedsUploadCap(size, maxUpload) {
  return size > maxUpload;
}
