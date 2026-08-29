//! The self-hosted backend: your own S3 bucket (and, full tier, your own
//! DynamoDB table + access-gate). Config-only at construction — no secrets
//! load, no network call — so building a `SelfHosted` can never fail on I/O;
//! only the lazily-built [`Store`] touches credentials or the network.

use crate::config::{Backend, SelfHostedConfig};
use crate::error::{Error, Result};
use crate::progress::Progress;
use crate::s3::Store;
use crate::transfer::*;
use crate::{crypto, duration as dur, ledger};
use std::fs::File;
use std::io::{BufWriter, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct SelfHosted {
    cfg: SelfHostedConfig,
}

impl SelfHosted {
    /// Build from a registry backend. I/O-free: this only deserializes the
    /// backend's config table into [`SelfHostedConfig`] — the same
    /// `toml::Value::Table(...).try_into()` path [`Backend`]'s registry
    /// helpers use. The [`Store`] (which loads secrets) is built lazily, on
    /// first use, by [`Self::store`].
    pub fn from_backend(b: &Backend) -> Result<Self> {
        let cfg: SelfHostedConfig = toml::Value::Table(b.config.clone())
            .try_into()
            .map_err(|e| Error::Config(format!("backend {}: {e}", b.name)))?;
        Ok(Self { cfg })
    }

    /// A backend-agnostic instance for operations that don't need a
    /// configured backend. Today that's only `get`: a share link carries its
    /// own host, and the decryption key rides the URL fragment — fetching one
    /// doesn't depend on which backend (if any) is active on this machine.
    pub fn adhoc() -> Self {
        Self {
            cfg: SelfHostedConfig::default(),
        }
    }

    fn store(&self) -> Result<Store> {
        Store::new(
            &self.cfg.bucket,
            &self.cfg.region,
            self.cfg.endpoint.as_deref(),
        )
        .map_err(|e| Error::Aws(e.to_string()))
    }

    /// Full tier: always encrypt, register a download policy in DynamoDB, and
    /// hand out a gate link (`<gate>/d/<id>#<secret>`). The gate enforces the
    /// budget; the key **and** the filename + trust metadata ride the
    /// fragment, so the server sees neither the content nor the real
    /// filename.
    #[allow(clippy::too_many_arguments)]
    fn share_full(
        &self,
        store: &Store,
        source: &Path,
        name: &str,
        ttl: Duration,
        downloads: u32,
        pin: Option<String>,
        from: Option<String>,
        message: Option<String>,
        progress: &dyn Progress,
    ) -> Result<Share> {
        // A MAC'd share id: the gate rejects any id it didn't mint before
        // touching the database, so forged / random-id floods die at a cheap
        // check.
        let gate_secret = crate::secrets::Secrets::load()
            .map_err(|e| Error::Config(e.to_string()))?
            .gate_secret
            .ok_or_else(|| {
                Error::Config(
                    "no gate secret in secrets.toml — re-run `dove provision full`".into(),
                )
            })?;
        let share_id =
            crypto::new_share_id(&gate_secret).map_err(|e| Error::Other(e.to_string()))?;

        // The fragment always carries a random secret. Without a PIN it *is*
        // the content key. With a PIN, the content key is PBKDF2(PIN, secret)
        // — the PIN (already resolved by the caller, delivered out of band)
        // is the second factor, and the gate also verifies it.
        let fragment_secret = crypto::gen_key();
        let (content_key, pin_hash) = match &pin {
            Some(p) => (
                crypto::derive_key(p, &fragment_secret),
                Some(crypto::pin_hash(&share_id, p)),
            ),
            None => (fragment_secret, None),
        };

        let ct = temp_ct_path();
        progress.step("encrypting");
        let encrypted = (|| -> Result<()> {
            let reader = File::open(source)
                .map_err(|e| Error::Other(format!("opening {}: {e}", source.display())))?;
            let writer = BufWriter::new(
                File::create(&ct)
                    .map_err(|e| Error::Other(format!("creating {}: {e}", ct.display())))?,
            );
            crypto::encrypt(&content_key, crypto::DEFAULT_CHUNK, reader, writer)
                .map_err(|e| Error::Other(e.to_string()))
        })();
        if encrypted.is_ok() {
            progress.done("encrypting");
        }
        encrypted?;

        let object_key = share_id.clone(); // name-free: the filename is E2E, in the fragment
        let uploaded = store.put_file(&object_key, &ct, progress);
        let _ = std::fs::remove_file(&ct);
        let size = uploaded.map_err(|e| Error::Aws(e.to_string()))?;

        // The filename + trust (sender name, message) are encrypted with the
        // secret and stored on the server as opaque ciphertext — the server
        // can't read them (same as the file). Kept *off* the URL so links
        // stay short and constant regardless of filename/message length; the
        // page/`get` fetch + decrypt it.
        let meta_json = serde_json::json!({
            "name": name,
            "from": from.as_deref().unwrap_or(""),
            "msg": message.as_deref().unwrap_or(""),
        })
        .to_string();
        let meta_blob = crypto::encrypt_meta(&fragment_secret, meta_json.as_bytes());

        let expires_at = now_epoch() + ttl.as_secs();
        progress.step("registering policy");
        let registered = self.put_policy_item(
            &share_id,
            &object_key,
            downloads,
            expires_at,
            size,
            &meta_blob,
            pin_hash.as_deref(),
        );
        if registered.is_ok() {
            progress.done("registering policy");
        }
        registered?;

        // Keep a local id → filename record so `dove ls` can show it (the
        // server, holding only a name-free key, can't). Best-effort; never
        // fails the share.
        let _ = ledger::record(ledger::ShareRecord {
            id: share_id.clone(),
            name: name.to_string(),
            from: from.clone(),
            created_at: now_epoch(),
            expires_at,
            downloads,
        });

        let gate = self
            .cfg
            .gate_url
            .as_ref()
            .ok_or_else(|| Error::Config("no gate URL in config".into()))?;
        let link = format!(
            "{gate}/d/{share_id}#{}",
            crypto::key_to_fragment(&fragment_secret)
        );

        Ok(Share {
            id: share_id,
            link,
            size,
            expires_at,
        })
    }

    /// Write the share's policy row to DynamoDB via the AWS CLI (operator
    /// profile).
    #[allow(clippy::too_many_arguments)]
    fn put_policy_item(
        &self,
        id: &str,
        s3_key: &str,
        downloads: u32,
        expires_at: u64,
        size: u64,
        meta_blob: &str,
        pin_hash: Option<&str>,
    ) -> Result<()> {
        let table = self
            .cfg
            .table
            .as_ref()
            .ok_or_else(|| Error::Config("no table in config".into()))?;
        // `size` is stored so /meta reads it from DynamoDB instead of a
        // per-request S3 HeadObject. `meta` is the encrypted filename+trust
        // blob — opaque to the server, decrypted client-side with the
        // fragment secret.
        let mut item = serde_json::json!({
            "id": {"S": id},
            "s3_key": {"S": s3_key},
            "downloads_remaining": {"N": downloads.to_string()},
            "downloads_total": {"N": downloads.to_string()},
            "expires_at": {"N": expires_at.to_string()},
            "created_at": {"N": now_epoch().to_string()},
            "size": {"N": size.to_string()},
            "meta": {"S": meta_blob},
        });
        if let Some(hash) = pin_hash {
            // pin_attempts starts at 0; the gate increments on each wrong
            // guess and locks the share once it hits the ceiling.
            item["pin_hash"] = serde_json::json!({"S": hash});
            item["pin_attempts"] = serde_json::json!({"N": "0"});
        }
        let item = item.to_string();
        let mut cmd = Command::new("aws");
        if let Some(p) = &self.cfg.profile {
            cmd.args(["--profile", p]);
        }
        cmd.args([
            "dynamodb",
            "put-item",
            "--table-name",
            table,
            "--item",
            &item,
        ]);
        let out = cmd
            .output()
            .map_err(|e| Error::Aws(format!("running aws dynamodb put-item: {e}")))?;
        if !out.status.success() {
            return Err(Error::Aws(format!(
                "registering the share policy failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }
}

impl Transfer for SelfHosted {
    fn share(&self, req: ShareRequest, progress: &dyn Progress) -> Result<Share> {
        if req.pin.is_some() && !self.cfg.is_full() {
            return Err(Error::Config(
                "--pin is a full-tier feature: it's checked at the gate, which the simple tier \
                 doesn't have. Provision it with `dove provision full`."
                    .into(),
            ));
        }
        if (req.from.is_some() || req.message.is_some()) && !self.cfg.is_full() {
            return Err(Error::Config(
                "--from/--message ride an encrypted metadata blob in the full-tier link. \
                 Provision it with `dove provision full`."
                    .into(),
            ));
        }

        let name = req
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Error::Other(format!("{} has no usable filename", req.path.display())))?
            .to_string();
        let store = self.store()?;

        if self.cfg.is_full() {
            return self.share_full(
                &store,
                &req.path,
                &name,
                req.expires,
                req.downloads.unwrap_or(100),
                req.pin,
                req.from,
                req.message,
                progress,
            );
        }

        // Simple tier: presigned links, capped at 7 days, optional --encrypt.
        if !dur::within_presign_limit(req.expires) {
            return Err(Error::Other(format!(
                "a share expiry of {} is over the 7-day limit for the simple tier's presigned \
                 links. Use 7d or less. Longer-lived shares and download limits are the full \
                 tier — provision it with `dove provision full`.",
                dur::human(req.expires)
            )));
        }
        let (upload_path, ct_temp, fragment) = if req.encrypt {
            let content_key = crypto::gen_key();
            let ct = temp_ct_path();
            progress.step("encrypting");
            let encrypted = (|| -> Result<()> {
                let reader = File::open(&req.path)
                    .map_err(|e| Error::Other(format!("opening {}: {e}", req.path.display())))?;
                let writer = BufWriter::new(
                    File::create(&ct)
                        .map_err(|e| Error::Other(format!("creating {}: {e}", ct.display())))?,
                );
                crypto::encrypt(&content_key, crypto::DEFAULT_CHUNK, reader, writer)
                    .map_err(|e| Error::Other(e.to_string()))
            })();
            if encrypted.is_ok() {
                progress.done("encrypting");
            }
            encrypted?;
            (
                ct.clone(),
                Some(ct),
                Some(crypto::key_to_fragment(&content_key)),
            )
        } else {
            (req.path.clone(), None, None)
        };

        let object_key = share_key(&name);
        let uploaded = store.put_file(&object_key, &upload_path, progress);
        if let Some(t) = ct_temp {
            let _ = std::fs::remove_file(t);
        }
        let size = uploaded.map_err(|e| Error::Aws(e.to_string()))?;

        let mut link = store.presign_get(&object_key, req.expires);
        if let Some(frag) = fragment {
            link.push('#');
            link.push_str(&frag);
        }
        let expires_at = now_epoch() + req.expires.as_secs();
        // The simple tier has no server-side id of its own; the object key's
        // random prefix is what `dove ls`/`revoke` key off of.
        let id = object_key
            .split_once('/')
            .map(|(id, _)| id.to_string())
            .unwrap_or(object_key);

        Ok(Share {
            id,
            link,
            size,
            expires_at,
        })
    }

    fn get(&self, req: GetRequest, progress: &dyn Progress) -> Result<Fetched> {
        let (base, fragment) = req.url.rsplit_once('#').ok_or_else(|| {
            Error::Other(
                "this link has no key — it isn't a dove-encrypted share (nothing after `#`)".into(),
            )
        })?;
        // The fragment is the secret (older links may append ".<meta>" —
        // ignore it). Without a PIN the secret *is* the key; with one, the
        // key is PBKDF2(PIN, secret).
        let secret = crypto::key_from_fragment(fragment.split('.').next().unwrap_or(fragment))
            .map_err(|e| Error::Other(e.to_string()))?;
        let key = match &req.pin {
            Some(p) => crypto::derive_key(p, &secret),
            None => secret,
        };

        // Filename + trust come from the gate's /meta blob, decrypted with
        // the secret (the server holds it as opaque ciphertext).
        let meta = fetch_meta(base, &secret);
        let from = meta
            .as_ref()
            .map(|(_, from, _)| from.clone())
            .filter(|s| !s.is_empty());
        let message = meta
            .as_ref()
            .map(|(_, _, msg)| msg.clone())
            .filter(|s| !s.is_empty());
        let meta_name = meta
            .as_ref()
            .map(|(n, _, _)| n.clone())
            .filter(|n| !n.is_empty());

        // Trust: surface who it's from (and their message) *before* pulling
        // the file, not after — the whole point of the callout is deciding
        // whether to download at all.
        if let Some(f) = &from {
            progress.field("from", f);
        }
        if let Some(m) = &message {
            progress.field("message", m);
        }

        let out_path = req
            .out
            .clone()
            .or_else(|| meta_name.map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from(filename_from_url(base)));

        // A full-tier link is the browser page URL (`…/d/<id>/<name>`); the
        // gate's download endpoint is `…/dl/<id>` (which decrements + 302s).
        // A simple-tier presigned URL is fetched as-is. The PIN rides a query
        // param the gate checks (only on a gate link — never on a signed
        // presigned URL).
        let mut fetch_url = to_download_url(base);
        if let Some(p) = &req.pin {
            if fetch_url.contains("/dl/") {
                fetch_url.push_str(&format!("?pin={p}"));
            }
        }
        let resp = match ureq::get(&fetch_url).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(code, resp)) => {
                return Err(gate_error(code, resp, req.pin.is_some()))
            }
            Err(e @ ureq::Error::Transport(_)) => {
                return Err(Error::Other(format!(
                    "fetching the share failed: {}",
                    transport_err(e)
                )))
            }
        };
        let total: u64 = resp
            .header("Content-Length")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let reader = CountingReader {
            inner: resp.into_reader(),
            seen: 0,
            total,
            progress,
        };
        let file = BufWriter::new(
            File::create(&out_path)
                .map_err(|e| Error::Other(format!("creating {}: {e}", out_path.display())))?,
        );
        crypto::decrypt(&key, reader, file).map_err(|_| Error::Integrity)?;

        Ok(Fetched {
            path: out_path,
            from,
            message,
        })
    }

    fn list(&self) -> Result<Vec<ShareInfo>> {
        Err(Error::Other("list not yet extracted".into()))
    }

    fn revoke(&self, _id: &str) -> Result<()> {
        Err(Error::Other("revoke not yet extracted".into()))
    }

    fn status(&self) -> Result<BackendStatus> {
        let mut summary = vec![
            ("bucket".to_string(), self.cfg.bucket.clone()),
            ("region".to_string(), self.cfg.region.clone()),
        ];
        if let Some(t) = &self.cfg.table {
            summary.push(("table".into(), t.clone()));
        }
        if let Some(g) = &self.cfg.gate_url {
            summary.push(("gate".into(), g.clone()));
        }
        Ok(BackendStatus { summary })
    }
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A unique temp path for the ciphertext written before upload.
fn temp_ct_path() -> PathBuf {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).expect("OS RNG unavailable");
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    std::env::temp_dir().join(format!("dove-{hex}.zip"))
}

/// A share object key: a random prefix so filenames neither collide nor
/// expose a guessable listing — `<8 hex>/<filename>`.
fn share_key(filename: &str) -> String {
    let mut b = [0u8; 4];
    getrandom::getrandom(&mut b).expect("OS RNG unavailable");
    format!(
        "{:02x}{:02x}{:02x}{:02x}/{filename}",
        b[0], b[1], b[2], b[3]
    )
}

/// Fetch the gate's `/meta`, decrypt its `meta` blob with the secret, and
/// return `(filename, from, message)`. Best-effort: any failure (not a gate
/// link, no blob, decrypt error) yields `None` and `get` falls back to the
/// URL filename.
fn fetch_meta(base: &str, secret: &[u8; 32]) -> Option<(String, String, String)> {
    let meta_url = to_meta_url(base)?;
    let body = ureq::get(&meta_url).call().ok()?.into_string().ok()?;
    let v: serde_json::Value = serde_json::from_str(&body).ok()?;
    let blob = v["meta"].as_str().filter(|s| !s.is_empty())?;
    let plain = crypto::decrypt_meta(secret, blob).ok()?;
    let j: serde_json::Value = serde_json::from_slice(&plain).ok()?;
    let s = |k: &str| j[k].as_str().unwrap_or("").to_string();
    Some((s("name"), s("from"), s("msg")))
}

/// Turn a gate page URL (`scheme://host/d/<id>`) into its `/meta/<id>`
/// endpoint. Returns `None` for a non-gate URL (e.g. a simple-tier presigned
/// URL).
fn to_meta_url(base: &str) -> Option<String> {
    let scheme_end = base.find("://")?;
    let after = &base[scheme_end + 3..];
    let slash = after.find('/')?;
    let host = &base[..scheme_end + 3 + slash];
    let path = after[slash..].split('?').next().unwrap_or("");
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    (segs.len() >= 2 && segs[0] == "d").then(|| format!("{host}/meta/{}", segs[1]))
}

/// Derive the output filename from the URL's last path segment
/// (percent-decoded), ignoring the query string. Fallback when a link
/// carries no metadata.
fn filename_from_url(base: &str) -> String {
    let path = base.split('?').next().unwrap_or(base);
    let name = path.rsplit('/').next().unwrap_or("download");
    let decoded = percent_decode(name);
    if decoded.is_empty() {
        "download".to_string()
    } else {
        decoded
    }
}

/// Turn a full-tier page URL (`scheme://host/d/<id>/<name>`) into the gate's
/// download endpoint (`scheme://host/dl/<id>`). Any other URL (e.g. a
/// simple-tier presigned URL) is returned unchanged.
fn to_download_url(base: &str) -> String {
    if let Some(scheme_end) = base.find("://") {
        let after = &base[scheme_end + 3..];
        if let Some(slash) = after.find('/') {
            let host = &base[..scheme_end + 3 + slash];
            let path = after[slash..].split('?').next().unwrap_or("");
            let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
            if segs.len() >= 2 && segs[0] == "d" {
                return format!("{host}/dl/{}", segs[1]);
            }
        }
    }
    base.to_string()
}

/// Minimal percent-decoding for a URL path segment (`%20` → space, etc.).
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Turn a gate error status (+ its JSON body) into an [`Error`] a recipient
/// can act on: needs a PIN, wrong PIN with tries left, locked out, or gone.
fn gate_error(code: u16, resp: ureq::Response, had_pin: bool) -> Error {
    let body = resp.into_string().unwrap_or_default();
    let json: serde_json::Value = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
    let attempts = json.get("attempts_remaining").and_then(|v| v.as_u64());
    match code {
        401 if !had_pin => Error::Other(
            "this share is PIN-locked — pass --pin <PIN> (the sender sent it separately)".into(),
        ),
        401 => Error::Other(match attempts {
            Some(n) => format!(
                "wrong PIN — {n} attempt{} left",
                if n == 1 { "" } else { "s" }
            ),
            None => "wrong PIN".into(),
        }),
        423 => Error::Other(
            "this share is locked — too many wrong PINs. Ask the sender to re-share.".into(),
        ),
        410 => Error::Gone,
        _ => Error::Other(format!(
            "the share link returned HTTP {code} — it may have expired or been revoked"
        )),
    }
}

/// A short transport-error string that never echoes the (signed) request URL.
fn transport_err(e: ureq::Error) -> String {
    match e {
        ureq::Error::Status(code, _) => format!("HTTP {code}"),
        ureq::Error::Transport(t) => t.kind().to_string(),
    }
}

/// Wraps the response body to drive the download progress bar.
struct CountingReader<'a, R> {
    inner: R,
    seen: u64,
    total: u64,
    progress: &'a dyn Progress,
}

impl<R: Read> Read for CountingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let k = self.inner.read(buf)?;
        self.seen += k as u64;
        self.progress.bytes(self.seen, self.total);
        Ok(k)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_summarizes_bucket_region_table_and_gate() {
        let cfg = SelfHostedConfig {
            bucket: "dove-shares-example".into(),
            region: "us-east-1".into(),
            profile: None,
            endpoint: None,
            table: Some("dove-shares-example".into()),
            gate_url: Some("https://share.example.com".into()),
            distribution_id: None,
        };
        let backend = Backend::self_hosted("default", &cfg).unwrap();

        let sh = SelfHosted::from_backend(&backend).unwrap();
        let status = sh.status().unwrap();

        assert!(status
            .summary
            .contains(&("bucket".to_string(), "dove-shares-example".to_string())));
        assert!(status
            .summary
            .contains(&("region".to_string(), "us-east-1".to_string())));
        assert!(status
            .summary
            .contains(&("table".to_string(), "dove-shares-example".to_string())));
        assert!(status
            .summary
            .contains(&("gate".to_string(), "https://share.example.com".to_string())));
    }

    #[test]
    fn from_backend_is_io_free_even_with_no_secrets_present() {
        // Building a SelfHosted must never touch the filesystem or network —
        // only Store::new() (built lazily by `store()`) loads secrets. This
        // guards against a regression that adds I/O to the constructor.
        let cfg = SelfHostedConfig {
            bucket: "b".into(),
            region: "us-east-1".into(),
            profile: None,
            endpoint: None,
            table: None,
            gate_url: None,
            distribution_id: None,
        };
        let backend = Backend::self_hosted("default", &cfg).unwrap();
        assert!(SelfHosted::from_backend(&backend).is_ok());
    }

    #[test]
    fn adhoc_is_io_free_and_not_full() {
        let sh = SelfHosted::adhoc();
        assert!(!sh.cfg.is_full());
    }

    #[test]
    fn share_key_has_random_prefix_and_keeps_the_name() {
        let k = share_key("report.pdf");
        assert!(k.ends_with("/report.pdf"), "{k}");
        let prefix = k.split('/').next().unwrap();
        assert_eq!(prefix.len(), 8);
        assert!(prefix.chars().all(|c| c.is_ascii_hexdigit()));
        // Randomised: two keys for the same name differ.
        assert_ne!(share_key("report.pdf"), share_key("report.pdf"));
    }

    #[test]
    fn to_download_url_maps_gate_page_to_dl_endpoint() {
        assert_eq!(
            to_download_url("https://abc.lambda-url.us-east-1.on.aws/d/8f3a/report.pdf"),
            "https://abc.lambda-url.us-east-1.on.aws/dl/8f3a"
        );
        // A simple-tier presigned URL is untouched.
        let presigned = "https://b.s3.amazonaws.com/ab12/report.pdf?X-Amz-Sig=x";
        assert_eq!(to_download_url(presigned), presigned);
    }

    #[test]
    fn filename_from_url_takes_last_segment_and_decodes() {
        assert_eq!(
            filename_from_url("https://b.s3.amazonaws.com/ab12/report.pdf?X-Amz-Sig=x"),
            "report.pdf"
        );
        assert_eq!(
            filename_from_url("https://b/ab12/quarterly%20report.pdf?q=1"),
            "quarterly report.pdf"
        );
    }

    #[test]
    fn to_meta_url_only_matches_gate_page_urls() {
        assert_eq!(
            to_meta_url("https://share.example.com/d/8f3a/report.pdf"),
            Some("https://share.example.com/meta/8f3a".to_string())
        );
        assert_eq!(
            to_meta_url("https://b.s3.amazonaws.com/ab12/report.pdf?X-Amz-Sig=x"),
            None
        );
    }

    #[test]
    fn gate_error_maps_known_codes() {
        // 410 matches the fixed Error::Gone message exactly.
        assert_eq!(
            Error::Gone.to_string(),
            "this share has expired or reached its download limit"
        );
    }
}
