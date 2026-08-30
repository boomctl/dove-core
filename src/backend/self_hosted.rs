//! The self-hosted backend: your own S3 bucket (and, full tier, your own
//! DynamoDB table + access-gate). Config-only at construction — no secrets
//! load, no network call — so building a `SelfHosted` can never fail on I/O;
//! only the lazily-built [`Store`] touches credentials or the network.

use crate::config::{Backend, SelfHostedConfig};
use crate::error::{Error, Result};
use crate::progress::Progress;
use crate::request::{CreateRequest, NewRequest, RequestStatus};
use crate::request_ledger::{self, RequestRecord};
use crate::s3::Store;
use crate::transfer::*;
use crate::{crypto, duration as dur, ledger};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The full-tier gate's on/off state, as reported by `dove gate status`.
pub struct GateState {
    pub enabled: bool,
}

#[derive(Debug)]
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
        body: InputBody,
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

        // CORE-005 pt2: the ciphertext lands in a `TempFile` guard — 0600 at
        // creation, removed on drop regardless of how this scope exits
        // (including the `encrypted?` early return two lines down, which used
        // to leak `ct` before this guard existed). `open_input_reader`
        // resolves `body` (a path or a caller-supplied stream) into the same
        // `Read` seam `crypto::encrypt` already accepted, so a path and an
        // equivalent stream produce byte-compatible ciphertext.
        let (ct_guard, ct_file) = TempFile::create(temp_ct_path())?;
        progress.step("encrypting");
        let encrypted = (|| -> Result<()> {
            let reader = open_input_reader(body)?;
            crypto::encrypt(
                &content_key,
                crypto::DEFAULT_CHUNK,
                reader,
                BufWriter::new(ct_file),
            )
            .map_err(|e| Error::Other(e.to_string()))
        })();
        if encrypted.is_ok() {
            progress.done("encrypting");
        }
        encrypted?;

        // name-free: the filename is E2E, in the fragment.
        let object_key = full_tier_object_key(&share_id);
        let uploaded = store.put_file(&object_key, ct_guard.path(), progress);
        drop(ct_guard);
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

    /// Write the share's policy row to DynamoDB using the **scoped IAM key**
    /// (which `provision` grants `dynamodb:PutItem`) — never the operator
    /// profile, so `dove share` needs no elevated credentials.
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
        let secrets = crate::secrets::Secrets::load()
            .map_err(|e| Error::Config(format!("loading scoped credentials: {e}")))?;
        let mut cmd = Command::new("aws");
        cmd.env("AWS_ACCESS_KEY_ID", &secrets.access_key_id)
            .env("AWS_SECRET_ACCESS_KEY", &secrets.secret_access_key)
            .env("AWS_DEFAULT_REGION", &self.cfg.region);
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

    /// Mint a `dove request`: the PIN-gated ask for someone else to upload a
    /// file to you. Mirrors `share_full` run backwards — a MAC'd id, a fresh
    /// fragment secret, an encrypted trust blob — but the row this writes
    /// tracks an upload budget instead of a download budget, and there's no
    /// content to encrypt yet (the other side supplies that later, via the
    /// gate's `/up` + `/done`). Full tier only: a request needs the gate +
    /// table the simple tier doesn't have.
    pub fn create_request(&self, req: CreateRequest, p: &dyn Progress) -> Result<NewRequest> {
        // Caller-input shape checks first — pure, no I/O — so a bad budget or
        // PIN never costs a network round trip (see `src/policy.rs`).
        crate::policy::validate_uploads(req.uploads)?;
        crate::policy::validate_pin(req.pin.as_deref())?;

        if !self.cfg.is_full() {
            return Err(Error::Config(
                "dove request needs the full tier (a gate + DynamoDB table) — provision it \
                 with `dove provision full`."
                    .into(),
            ));
        }

        let gate_secret = crate::secrets::Secrets::load()
            .map_err(|e| Error::Config(e.to_string()))?
            .gate_secret
            .ok_or_else(|| {
                Error::Config(
                    "no gate secret in secrets.toml — re-run `dove provision full`".into(),
                )
            })?;
        let id = crypto::new_share_id(&gate_secret).map_err(|e| Error::Other(e.to_string()))?;

        // The fragment secret is the content key for whatever gets uploaded,
        // and the key for both meta blobs — never the PIN, which is only the
        // gate's upload-authorization factor (see the wire contract). It
        // never reaches the gate; it rides the URL fragment, and the local
        // ledger below is the only other place it's kept.
        let fragment_secret = crypto::gen_key();
        let pin_hash = req.pin.as_deref().map(|pin| crypto::pin_hash(&id, pin));

        // The trust blob: who's asking, their message, and what they're
        // asking for. Encrypted with the fragment secret, so the gate holds
        // it as opaque ciphertext (same as a share's meta blob) — the
        // upload page decrypts it to show the uploader who they're trusting.
        let meta_json = serde_json::json!({
            "from": req.from.as_deref().unwrap_or(""),
            "msg": req.message.as_deref().unwrap_or(""),
            "desc": req.description,
        })
        .to_string();
        let meta_blob = crypto::encrypt_meta(&fragment_secret, meta_json.as_bytes());

        let expires_at = now_epoch() + req.expires.as_secs();
        p.step("registering request");
        let registered = self.put_request_item(
            &id,
            req.uploads,
            expires_at,
            pin_hash.as_deref(),
            &meta_blob,
        );
        if registered.is_ok() {
            p.done("registering request");
        }
        registered?;

        // A local record of {id, fragment, description} is the only way
        // `dove requests`/`collect` can later decrypt whatever comes in —
        // the gate never sees the fragment, and (unlike a share) it's never
        // handed to anyone else either: this ledger row is the requester's
        // ONLY durable copy of the decryption key. Best-effort like the
        // share ledger — a write failure never fails the request itself,
        // since the link below still carries the fragment — but silent is
        // wrong here, so a failure surfaces as a progress warning instead of
        // being swallowed.
        let fragment = crypto::key_to_fragment(&fragment_secret);
        if let Err(e) = request_ledger::record(RequestRecord {
            id: id.clone(),
            fragment: fragment.clone(),
            description: req.description.clone(),
            created_at: now_epoch(),
        }) {
            p.field(
                "warning",
                &format!(
                    "couldn't save this request locally ({e}) — keep the printed link; \
                     it carries your only decryption key"
                ),
            );
        }

        let gate = self
            .cfg
            .gate_url
            .as_ref()
            .ok_or_else(|| Error::Config("no gate URL in config".into()))?;
        let link = request_link(gate, &id, &fragment);

        Ok(NewRequest { id, link })
    }

    /// Live status of a request, straight from the gate's `/rmeta/<id>` — no
    /// local fulfilment state exists (the gate is the only side that knows
    /// whether anything's been uploaded).
    pub fn request_status(&self, rec: &RequestRecord) -> Result<RequestStatus> {
        let gate = self
            .cfg
            .gate_url
            .as_ref()
            .ok_or_else(|| Error::Config("no gate URL in config".into()))?;
        let body = fetch_rmeta(gate, &rec.id)?;
        let fragment_secret =
            crypto::key_from_fragment(&rec.fragment).map_err(|e| Error::Other(e.to_string()))?;
        Ok(rmeta_to_status(&body, &fragment_secret))
    }

    /// Collect what was uploaded: confirm the gate says `received`, decrypt
    /// the filename from `/rmeta`'s `upload_meta`, then download the object
    /// directly (the scoped key already has `s3:GetObject` — no gate
    /// endpoint is involved in the download itself) and decrypt it with the
    /// fragment secret. Mirrors `get()`'s download+decrypt path.
    pub fn collect_request(
        &self,
        rec: &RequestRecord,
        out: Option<PathBuf>,
        p: &dyn Progress,
    ) -> Result<Fetched> {
        let gate = self
            .cfg
            .gate_url
            .as_ref()
            .ok_or_else(|| Error::Config("no gate URL in config".into()))?;
        let body = fetch_rmeta(gate, &rec.id)?;
        let v: serde_json::Value = serde_json::from_str(&body)
            .map_err(|e| Error::Other(format!("parsing the gate's response: {e}")))?;
        if v["status"].as_str() != Some("received") {
            return Err(Error::Other(
                "this request hasn't been fulfilled yet".into(),
            ));
        }

        let fragment_secret =
            crypto::key_from_fragment(&rec.fragment).map_err(|e| Error::Other(e.to_string()))?;

        // The filename rides `upload_meta` (`name_meta` in the /rmeta JSON),
        // encrypted by the browser with the same fragment secret. Best-effort:
        // a missing/undecryptable blob falls back to a generic name rather
        // than failing the whole collect.
        let name = decrypt_meta_field(&v, "name_meta", &fragment_secret, "name")
            .unwrap_or_else(|| "upload".to_string());
        // The create-time trust blob rides `meta`, same secret.
        let from =
            decrypt_meta_field(&v, "meta", &fragment_secret, "from").filter(|s| !s.is_empty());
        let message =
            decrypt_meta_field(&v, "meta", &fragment_secret, "msg").filter(|s| !s.is_empty());

        let out_path = out.unwrap_or_else(|| PathBuf::from(&name));

        let store = self.store()?;
        let dl_url = store.presign_get(&format!("req/{}", rec.id), Duration::from_secs(300));
        let resp = match ureq::get(&dl_url).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(code, _)) => {
                return Err(Error::Aws(format!(
                    "downloading the upload failed: HTTP {code}"
                )))
            }
            Err(e @ ureq::Error::Transport(_)) => {
                return Err(Error::Network(format!(
                    "downloading the upload failed: {}",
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
            progress: p,
        };
        let file = BufWriter::new(
            File::create(&out_path)
                .map_err(|e| Error::Other(format!("creating {}: {e}", out_path.display())))?,
        );
        crypto::decrypt(&fragment_secret, reader, file).map_err(|_| Error::Integrity)?;

        Ok(Fetched {
            path: out_path,
            from,
            message,
        })
    }

    /// Revoke a request before it's fulfilled or expires. Two independent
    /// steps:
    ///
    /// 1. Mark the row revoked ([`Self::mark_request_revoked`]) — this alone
    ///    closes the gate's policy: afterward `/up` can't hand out a new
    ///    upload grant and `/done` can't finalize one (see `assets/gate.py`).
    ///    No fragment secret is involved; the scoped IAM key plus the MAC'd
    ///    id are all this needs — same as [`Self::put_request_item`].
    /// 2. Only when `delete_object` is `true`, also delete the uploaded
    ///    object (`req/<id>`) from S3 — an explicit, separate choice, never
    ///    the default, since a caller revoking a `waiting` request has
    ///    nothing to delete and a caller revoking a `received` one may still
    ///    want the file.
    ///
    /// Idempotent for every state a request can be in — `waiting`,
    /// `received`, `failed` (locked/rate-limited/expired), and
    /// already-`revoked` all succeed — because step 1's condition never
    /// inspects request state (see [`revoke_update`]) and S3's
    /// `DeleteObject` on a missing key is itself a no-op success. Revoking
    /// an id the gate never minted (or a typo) still fails, with
    /// [`Error::NotFound`].
    ///
    /// The two steps always run in this fixed order (never reversed), so a
    /// failure is always safe to retry with the same arguments: if the row
    /// update fails, nothing has changed and no delete was attempted — retry
    /// the whole call. If the row update succeeds but the delete fails, the
    /// policy is already closed (no further upload can land at `req/<id>`),
    /// and the only remaining work is the delete — retrying with
    /// `delete_object: true` picks that back up; it can never "undo" a
    /// revoke, since a repeat row-update is itself a no-op.
    pub fn revoke_request(&self, id: &str, delete_object: bool, p: &dyn Progress) -> Result<()> {
        if !self.cfg.is_full() {
            return Err(Error::Config(
                "dove requests revoke needs the full tier (a gate + DynamoDB table) — \
                 provision it with `dove provision full`."
                    .into(),
            ));
        }

        p.step("revoking request");
        self.mark_request_revoked(id)?;
        p.done("revoking request");

        if delete_object {
            p.step("deleting uploaded object");
            let store = self.store()?;
            store.delete_object(&format!("req/{id}")).map_err(|e| {
                Error::Aws(format!(
                    "the request is revoked (no further uploads are possible), but deleting \
                     the uploaded object failed: {e} — retry with the object-delete option to \
                     finish removing it"
                ))
            })?;
            p.done("deleting uploaded object");
        }

        Ok(())
    }

    /// Write the request's row to DynamoDB using the same scoped-key pattern
    /// as [`Self::put_policy_item`] — the operator's `dove request` never
    /// needs elevated credentials either.
    fn put_request_item(
        &self,
        id: &str,
        uploads: u32,
        expires_at: u64,
        pin_hash: Option<&str>,
        meta_blob: &str,
    ) -> Result<()> {
        let table = self
            .cfg
            .table
            .as_ref()
            .ok_or_else(|| Error::Config("no table in config".into()))?;
        let item = request_item_json(id, uploads, expires_at, pin_hash, meta_blob).to_string();
        let secrets = crate::secrets::Secrets::load()
            .map_err(|e| Error::Config(format!("loading scoped credentials: {e}")))?;
        let mut cmd = Command::new("aws");
        cmd.env("AWS_ACCESS_KEY_ID", &secrets.access_key_id)
            .env("AWS_SECRET_ACCESS_KEY", &secrets.secret_access_key)
            .env("AWS_DEFAULT_REGION", &self.cfg.region);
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
                "registering the request failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }

    /// Mark a request row revoked in DynamoDB, using the same scoped-key
    /// env-cred pattern as [`Self::put_request_item`] — never the operator's
    /// credentials. A conditional `update-item`, not a `put-item`: it edits
    /// only the `revoked` attribute (see [`revoke_update`] for why that's
    /// both idempotent and race-safe against a concurrent `/up`/`/done`), and
    /// its condition turns "no such row" or "not a request row" into
    /// [`Error::NotFound`] instead of silently upserting a bogus item.
    fn mark_request_revoked(&self, id: &str) -> Result<()> {
        let table = self
            .cfg
            .table
            .as_ref()
            .ok_or_else(|| Error::Config("no table in config".into()))?;
        let upd = revoke_update(id, now_epoch());
        let secrets = crate::secrets::Secrets::load()
            .map_err(|e| Error::Config(format!("loading scoped credentials: {e}")))?;
        let mut cmd = Command::new("aws");
        cmd.env("AWS_ACCESS_KEY_ID", &secrets.access_key_id)
            .env("AWS_SECRET_ACCESS_KEY", &secrets.secret_access_key)
            .env("AWS_DEFAULT_REGION", &self.cfg.region);
        cmd.args([
            "dynamodb",
            "update-item",
            "--table-name",
            table,
            "--key",
            &upd.key.to_string(),
            "--update-expression",
            upd.update_expression,
            "--condition-expression",
            upd.condition_expression,
            "--expression-attribute-values",
            &upd.expression_attribute_values.to_string(),
        ]);
        let out = cmd
            .output()
            .map_err(|e| Error::Aws(format!("running aws dynamodb update-item: {e}")))?;
        if out.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("ConditionalCheckFailedException") {
            return Err(Error::NotFound);
        }
        Err(Error::Aws(format!(
            "revoking the request failed: {}",
            stderr.trim()
        )))
    }

    /// Disable the full-tier gate: reserved concurrency 0, so every request
    /// fails fast at no cost — the same lever the cost breaker pulls
    /// automatically on a flood. Non-interactive; no terminal output (the
    /// caller renders the result).
    pub fn gate_disable(&self) -> Result<()> {
        let (profile, function) = self.gate_function()?;
        run_aws(
            profile.as_deref(),
            &[
                "lambda",
                "put-function-concurrency",
                "--function-name",
                &function,
                "--reserved-concurrent-executions",
                "0",
            ],
        )
    }

    /// Re-enable the gate (remove the reserved-concurrency override).
    pub fn gate_enable(&self) -> Result<()> {
        let (profile, function) = self.gate_function()?;
        run_aws(
            profile.as_deref(),
            &[
                "lambda",
                "delete-function-concurrency",
                "--function-name",
                &function,
            ],
        )
    }

    /// Whether the gate is currently enabled (reserved concurrency isn't 0).
    pub fn gate_status(&self) -> Result<GateState> {
        let (profile, function) = self.gate_function()?;
        let out = aws_cmd(
            profile.as_deref(),
            &[
                "lambda",
                "get-function-concurrency",
                "--function-name",
                &function,
                "--output",
                "json",
            ],
        )?;
        Ok(GateState {
            enabled: gate_enabled(&out.stdout),
        })
    }

    /// The gate Lambda's `(profile, function name)` from the config + AWS
    /// identity — `dove-gate-<account>`, the name `provision full` gives it.
    fn gate_function(&self) -> Result<(Option<String>, String)> {
        if !self.cfg.is_full() {
            return Err(Error::Other(
                "this config has no gate — it isn't full tier (`dove provision full`)".into(),
            ));
        }
        let out = aws_cmd(
            self.cfg.profile.as_deref(),
            &[
                "sts",
                "get-caller-identity",
                "--query",
                "Account",
                "--output",
                "text",
            ],
        )?;
        if !out.status.success() {
            return Err(Error::Aws(format!(
                "resolving the AWS account: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let account = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok((self.cfg.profile.clone(), format!("dove-gate-{account}")))
    }
}

impl Transfer for SelfHosted {
    fn share(&self, req: ShareRequest, progress: &dyn Progress) -> Result<Share> {
        // Caller-input shape check first — pure, no I/O — so a malformed PIN
        // never costs a network round trip (see `src/policy.rs`).
        crate::policy::validate_pin(req.pin.as_deref())?;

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

        // CORE-005 pt2: resolve `req.input` into a filename + a body (a path
        // or a caller-supplied stream) — both kinds now converge below onto
        // the same temp-file staging, replacing the pt1 shim that rejected
        // `InputBody::Reader` outright.
        let NamedInput {
            filename: name,
            body,
        } = req.input;
        if name.is_empty() {
            return Err(Error::Other(match &body {
                InputBody::Path(p) => format!("{} has no usable filename", p.display()),
                InputBody::Reader { .. } => "this input has no usable filename".into(),
            }));
        }
        let store = self.store()?;

        if self.cfg.is_full() {
            return self.share_full(
                &store,
                body,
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

        // Convergence table (CORE-005 design "Convergence"):
        //   encrypted (any input)     -> crypto::encrypt into a ciphertext
        //                                `TempFile` (0600, same seam as
        //                                `share_full`).
        //   simple, no-encrypt, Path  -> `put_file` reads it DIRECTLY —
        //                                preserved exactly, no temp file.
        //   simple, no-encrypt,
        //   Reader                    -> `io::copy` into a plaintext
        //                                `TempFile` (0600) — the only new
        //                                temp file this task introduces.
        let (upload_path, temp_guard, fragment): (PathBuf, Option<TempFile>, Option<String>) =
            if req.encrypt {
                let content_key = crypto::gen_key();
                let (guard, file) = TempFile::create(temp_ct_path())?;
                progress.step("encrypting");
                let encrypted = (|| -> Result<()> {
                    let reader = open_input_reader(body)?;
                    crypto::encrypt(
                        &content_key,
                        crypto::DEFAULT_CHUNK,
                        reader,
                        BufWriter::new(file),
                    )
                    .map_err(|e| Error::Other(e.to_string()))
                })();
                if encrypted.is_ok() {
                    progress.done("encrypting");
                }
                encrypted?;
                let path = guard.path().to_path_buf();
                (
                    path,
                    Some(guard),
                    Some(crypto::key_to_fragment(&content_key)),
                )
            } else {
                match body {
                    InputBody::Path(p) => (p, None, None),
                    InputBody::Reader { mut reader, .. } => {
                        progress.step("staging");
                        let (guard, file) = TempFile::create(temp_plain_path())?;
                        // Bind the BufWriter and flush explicitly: a plain
                        // `io::copy(_, &mut BufWriter::new(file))` drops the
                        // writer at end-of-expression and swallows a
                        // final-tail flush error (device full on the last
                        // <8 KiB), silently uploading a truncated file.
                        let mut writer = BufWriter::new(file);
                        std::io::copy(&mut reader, &mut writer)
                            .map_err(|e| Error::Other(format!("staging the input: {e}")))?;
                        std::io::Write::flush(&mut writer)
                            .map_err(|e| Error::Other(format!("staging the input: {e}")))?;
                        progress.done("staging");
                        let path = guard.path().to_path_buf();
                        (path, Some(guard), None)
                    }
                }
            };

        let object_key = share_key(&name);
        let uploaded = store.put_file(&object_key, &upload_path, progress);
        drop(temp_guard);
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
                return Err(Error::Network(format!(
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

    /// The shares currently in the bucket. Full-tier shares are listed by id
    /// only: their filenames are end-to-end encrypted in the link, so the
    /// server (and therefore this) genuinely doesn't have them — the local
    /// ledger fills in what it can.
    fn list(&self) -> Result<Vec<ShareInfo>> {
        let store = self.store()?;
        let keys = store.list("").map_err(|e| Error::Aws(e.to_string()))?;
        let records: HashMap<String, ledger::ShareRecord> = ledger::load()
            .unwrap_or_default()
            .into_iter()
            .map(|r| (r.id.clone(), r))
            .collect();
        Ok(keys.iter().map(|k| share_info(k, &records)).collect())
    }

    /// Delete a share early, so its link 404s (it would have been reaped by
    /// the lifecycle rule anyway). Handles both name-free full-tier keys
    /// (`<id>`) and simple-tier keys (`<id>/<name>`).
    fn revoke(&self, id: &str) -> Result<()> {
        let store = self.store()?;
        let keys = store.list(id).map_err(|e| Error::Aws(e.to_string()))?;
        let key = keys
            .first()
            .ok_or_else(|| Error::Other(format!("no share with id {id}")))?;
        store
            .delete_object(key)
            .map_err(|e| Error::Aws(e.to_string()))?;
        let _ = ledger::remove(id);
        Ok(())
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

/// A unique temp path for the plaintext staged from a `Reader` input in the
/// simple, no-encrypt tier (CORE-005 pt2) — the only new temp file the
/// convergence introduces; a `Path` input in that tier skips staging
/// entirely (`put_file` reads it directly).
fn temp_plain_path() -> PathBuf {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).expect("OS RNG unavailable");
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    std::env::temp_dir().join(format!("dove-{hex}.tmp"))
}

/// RAII guard for a temp file dove stages before upload — the ciphertext
/// `share`/`share_full` write via `crypto::encrypt`, or the plaintext staged
/// from a `Reader` input. Closes two gaps the CORE-005 design flagged
/// ("Temp-file hardening"):
///
/// - **0600 at creation.** `create` chmods the file before any bytes are
///   written, reusing the same `Permissions::from_mode(0o600)` pattern
///   `request_ledger::set_private` uses for `requests.json`. Default
///   `File::create` perms (~0644, umask-dependent) would otherwise leave
///   plaintext or ciphertext group/world-readable for the file's whole
///   lifetime.
/// - **Drop-based cleanup.** `remove_file` runs whenever this guard goes out
///   of scope — including an `?` early return from a failed encrypt/stage —
///   not only the call site that used to run `remove_file` manually after
///   `put_file`. That closes the pre-existing leak where the full-tier
///   `encrypted?` early return skipped the old manual cleanup entirely,
///   leaving the temp ciphertext on disk on an encrypt failure.
///
/// Idempotent by construction: a `NotFound` on drop is the expected shape of
/// the success path (the caller may already have consumed the file), not an
/// error — and since `Drop` has no error channel to report through, every
/// `remove_file` outcome here is best-effort, same as the manual
/// `let _ = std::fs::remove_file(...)` call sites this replaces.
struct TempFile(PathBuf);

impl TempFile {
    /// Create (or truncate) the file at `path`, lock it to 0600 before any
    /// bytes are written, and hand back both the guard and the open handle
    /// to write into.
    fn create(path: PathBuf) -> Result<(Self, File)> {
        let file = File::create(&path)
            .map_err(|e| Error::Other(format!("creating {}: {e}", path.display())))?;
        set_temp_private(&path)?;
        Ok((Self(path), file))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Lock a staged temp file (ciphertext or plaintext) down to the owner
/// (0600) — the same `from_mode(0o600)` pattern `request_ledger.rs` uses for
/// `requests.json`.
#[cfg(unix)]
fn set_temp_private(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| Error::Other(format!("chmod 600 {}: {e}", path.display())))
}
#[cfg(not(unix))]
fn set_temp_private(_path: &Path) -> Result<()> {
    Ok(())
}

/// Resolve a `NamedInput`'s body into a byte source for `crypto::encrypt` (or
/// `io::copy`, for the no-encrypt Reader-staging cell): a `Path` opens the
/// file, mirroring the historical `File::open(source)`; a `Reader` is
/// already a stream and is handed through unchanged. Both converge on the
/// same staging call right after, so a path and an equivalent stream produce
/// byte-compatible containers (CORE-005 acceptance #1) — `crypto.rs` never
/// sees which kind of input it got.
fn open_input_reader(body: InputBody) -> Result<Box<dyn Read>> {
    match body {
        InputBody::Path(p) => {
            let f = File::open(&p)
                .map_err(|e| Error::Other(format!("opening {}: {e}", p.display())))?;
            Ok(Box::new(f))
        }
        InputBody::Reader { reader, .. } => Ok(reader),
    }
}

/// Map one S3 listing key (matched against the local ledger) to a
/// `ShareInfo` — the pure core of `list()`, split out so it's testable
/// without touching S3. A simple-tier key carries its name in the key itself
/// (`<id>/<name>`); a full-tier key is name-free, so the name (and expiry), if
/// known, come from the local ledger entry `share_full` recorded at share time.
fn share_info(key: &str, records: &HashMap<String, ledger::ShareRecord>) -> ShareInfo {
    match key.split_once('/') {
        Some((id, name)) => ShareInfo {
            id: id.to_string(),
            filename: Some(name.to_string()),
            expires_at: records.get(id).map(|r| r.expires_at).unwrap_or(0),
        },
        None => {
            let rec = records.get(key);
            ShareInfo {
                id: key.to_string(),
                filename: rec.map(|r| r.name.clone()),
                expires_at: rec.map(|r| r.expires_at).unwrap_or(0),
            }
        }
    }
}

/// The full-tier object key: identical to the share id — never the filename.
/// Factored out of `share_full` (CORE-005 pt3 test seam) purely so the
/// name-free invariant (acceptance #2) is directly testable without AWS
/// credentials or a live gate/DynamoDB/S3 round trip, matching this file's
/// existing pattern of pulling pure logic out of network-calling methods
/// (`share_key` below, `share_info`, `request_item_json`, `revoke_update`).
/// The signature itself is the proof: it takes only a `share_id`, so there is
/// no filename/body parameter for a `Reader` input's display name to travel
/// through, regardless of what future code calls it with.
fn full_tier_object_key(share_id: &str) -> String {
    share_id.to_string()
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

/// Build the request row's DynamoDB put-item JSON (typed-attribute form),
/// exactly as the wire contract specifies: `kind="request"`,
/// `uploads_remaining`/`uploads_total` both seeded from `uploads`,
/// `upload_attempts=0`, and — only when a PIN is set — `pin_hash` alongside
/// `pin_attempts=0`. The pure core of [`SelfHosted::put_request_item`], split
/// out so the exact attribute shape is testable without shelling out to
/// `aws`.
fn request_item_json(
    id: &str,
    uploads: u32,
    expires_at: u64,
    pin_hash: Option<&str>,
    meta_blob: &str,
) -> serde_json::Value {
    let mut item = serde_json::json!({
        "id": {"S": id},
        "kind": {"S": "request"},
        "uploads_remaining": {"N": uploads.to_string()},
        "uploads_total": {"N": uploads.to_string()},
        "expires_at": {"N": expires_at.to_string()},
        "upload_attempts": {"N": "0"},
        "meta": {"S": meta_blob},
    });
    if let Some(hash) = pin_hash {
        item["pin_hash"] = serde_json::json!({"S": hash});
        item["pin_attempts"] = serde_json::json!({"N": "0"});
    }
    item
}

/// The request link: `{gate}/r/{id}#{fragment}` — the request-page analogue
/// of `share_full`'s `{gate}/d/{id}#{fragment}`. Factored so the exact
/// assembly is testable without minting a real id/fragment.
fn request_link(gate: &str, id: &str, fragment: &str) -> String {
    format!("{gate}/r/{id}#{fragment}")
}

/// The pieces of a DynamoDB `update-item` call — separate from
/// [`request_item_json`]'s single `--item` blob because `update-item` takes
/// its key, expressions, and values as distinct CLI arguments.
struct RevokeUpdate {
    key: serde_json::Value,
    update_expression: &'static str,
    condition_expression: &'static str,
    expression_attribute_values: serde_json::Value,
}

/// Build the `update-item` call that marks a request row revoked (CORE-003)
/// — the pure core of [`SelfHosted::mark_request_revoked`], split out so the
/// exact wire shape is testable without shelling out to `aws`. Two
/// properties make revoking safe under concurrent gate activity and every
/// request lifecycle state:
///
/// - `SET revoked = if_not_exists(revoked, :ts)` touches only the `revoked`
///   attribute, so it can never race-clobber a concurrent `/up`'s
///   `upload_attempts` bump or `/done`'s `s3_key`/`uploads_remaining` write
///   — the same "partial SET, not an item overwrite" idiom `assets/gate.py`
///   already uses for those counters. `if_not_exists` also means a repeat
///   revoke keeps the *first* revoke's timestamp instead of sliding it
///   forward: idempotent by construction, not by catching a duplicate.
/// - The condition — `attribute_exists(id) AND kind = :kind` — never
///   inspects `uploads_remaining`, `expires_at`, `s3_key`, or `revoked`
///   itself, so revoking a `waiting`, `received`, `failed`, `expired`, or
///   already-`revoked` row all take the same path and succeed. It still
///   rejects an id `update-item` would otherwise silently upsert (a
///   typo'd/unknown id has no `id` attribute to match `attribute_exists`)
///   and keeps this from ever touching a share row that happens to land on
///   the same id space (share rows carry no `kind` attribute at all).
fn revoke_update(id: &str, revoked_at: u64) -> RevokeUpdate {
    RevokeUpdate {
        key: serde_json::json!({"id": {"S": id}}),
        update_expression: "SET revoked = if_not_exists(revoked, :ts)",
        condition_expression: "attribute_exists(id) AND kind = :kind",
        expression_attribute_values: serde_json::json!({
            ":ts": {"N": revoked_at.to_string()},
            ":kind": {"S": "request"},
        }),
    }
}

/// GET the gate's `/rmeta/<id>` and return the raw JSON body. Shared by
/// `request_status` and `collect_request`; a missing id (404) maps to
/// `Error::NotFound` since neither caller has a meaningful `RequestStatus`
/// for "the gate has never heard of this id".
fn fetch_rmeta(gate: &str, id: &str) -> Result<String> {
    let url = format!("{gate}/rmeta/{id}");
    match ureq::get(&url).call() {
        Ok(r) => r
            .into_string()
            .map_err(|e| Error::Network(format!("reading the gate's response: {e}"))),
        Err(ureq::Error::Status(404, _)) => Err(Error::NotFound),
        Err(ureq::Error::Status(code, _)) => Err(Error::Other(format!(
            "checking request status failed: HTTP {code}"
        ))),
        Err(e @ ureq::Error::Transport(_)) => Err(Error::Network(format!(
            "checking request status failed: {}",
            transport_err(e)
        ))),
    }
}

/// Map the gate's `/rmeta/<id>` JSON body to a [`RequestStatus`], decrypting
/// the uploaded filename (`name_meta`) with `fragment_secret` when the
/// status is `received`. Pure function — no network — so it's unit-testable
/// from a fixed JSON string. Malformed JSON (the gate should never send
/// this, but a proxy/CDN could mangle a body) maps to `Failed` rather than
/// panicking or silently reading as `Waiting`.
fn rmeta_to_status(body: &str, fragment_secret: &[u8; 32]) -> RequestStatus {
    let v: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            return RequestStatus::Failed {
                reason: "malformed response from the gate".into(),
            }
        }
    };
    match v["status"].as_str().unwrap_or("waiting") {
        "received" => {
            let size = v["size"].as_u64().unwrap_or(0);
            let name = decrypt_meta_field(&v, "name_meta", fragment_secret, "name")
                .unwrap_or_else(|| "(encrypted)".to_string());
            RequestStatus::Received { name, size }
        }
        "failed" => RequestStatus::Failed {
            reason: v["reason"].as_str().unwrap_or("failed").to_string(),
        },
        _ => RequestStatus::Waiting,
    }
}

/// Decrypt one string field out of a JSON body's named blob attribute
/// (`meta` or `name_meta`): base64url-decode + AES-GCM-decrypt the blob at
/// `v[blob_field]` with `fragment_secret`, then pull `json_key` out of the
/// resulting plaintext JSON. `None` on any failure along the way (missing
/// field, bad blob, wrong key, absent key in the plaintext) — every caller
/// treats this as best-effort and supplies its own fallback.
fn decrypt_meta_field(
    v: &serde_json::Value,
    blob_field: &str,
    fragment_secret: &[u8; 32],
    json_key: &str,
) -> Option<String> {
    let blob = v[blob_field].as_str()?;
    let plain = crypto::decrypt_meta(fragment_secret, blob).ok()?;
    let j: serde_json::Value = serde_json::from_slice(&plain).ok()?;
    j[json_key].as_str().map(|s| s.to_string())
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
        401 if !had_pin => Error::PinRequired(
            "this share is PIN-locked — pass --pin <PIN> (the sender sent it separately)".into(),
        ),
        401 => Error::PinRequired(match attempts {
            Some(n) => format!(
                "wrong PIN — {n} attempt{} left",
                if n == 1 { "" } else { "s" }
            ),
            None => "wrong PIN".into(),
        }),
        423 => Error::Locked(
            "this share is locked — too many wrong PINs. Ask the sender to re-share.".into(),
        ),
        410 => Error::Gone,
        _ => Error::Other(format!(
            "the share link returned HTTP {code} — it may have expired or been revoked"
        )),
    }
}

/// Run an `aws` subcommand for its side effect, erroring unless it exits 0.
fn run_aws(profile: Option<&str>, args: &[&str]) -> Result<()> {
    let out = aws_cmd(profile, args)?;
    if out.status.success() {
        return Ok(());
    }
    Err(Error::Aws(format!(
        "aws {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr).trim()
    )))
}

/// Shell out to the `aws` CLI (with `--profile`, if one is configured),
/// returning its raw output for the caller to interpret.
fn aws_cmd(profile: Option<&str>, args: &[&str]) -> Result<std::process::Output> {
    let mut cmd = Command::new("aws");
    if let Some(p) = profile {
        cmd.args(["--profile", p]);
    }
    cmd.args(args)
        .output()
        .map_err(|e| Error::Aws(format!("running aws {}: {e}", args.join(" "))))
}

/// Whether the gate is enabled, given the raw JSON stdout of `aws lambda
/// get-function-concurrency`. Reserved concurrency of exactly 0 means
/// disabled; anything else — including output that doesn't parse — reads as
/// enabled, the same fallback the CLI used before this was extracted.
fn gate_enabled(stdout: &[u8]) -> bool {
    let reserved = serde_json::from_slice::<serde_json::Value>(stdout)
        .ok()
        .and_then(|v| v["ReservedConcurrentExecutions"].as_i64());
    reserved != Some(0)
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

    /// The gate's recoverable codes must map to the typed variants a GUI can
    /// match on, while keeping the exact message text the CLI has always
    /// printed (`to_string()` unchanged pre- vs post-refactor).
    #[test]
    fn gate_error_maps_recoverable_codes_to_typed_variants() {
        let no_pin = gate_error(
            401,
            ureq::Response::new(401, "Unauthorized", "").unwrap(),
            false,
        );
        assert!(matches!(no_pin, Error::PinRequired(_)));
        assert_eq!(
            no_pin.to_string(),
            "this share is PIN-locked — pass --pin <PIN> (the sender sent it separately)"
        );

        let wrong_pin = gate_error(
            401,
            ureq::Response::new(401, "Unauthorized", r#"{"attempts_remaining":2}"#).unwrap(),
            true,
        );
        assert!(matches!(wrong_pin, Error::PinRequired(_)));
        assert_eq!(wrong_pin.to_string(), "wrong PIN — 2 attempts left");

        let locked = gate_error(423, ureq::Response::new(423, "Locked", "").unwrap(), true);
        assert!(matches!(locked, Error::Locked(_)));
        assert_eq!(
            locked.to_string(),
            "this share is locked — too many wrong PINs. Ask the sender to re-share."
        );
    }

    #[test]
    fn share_info_simple_tier_key_carries_its_own_name() {
        let info = share_info("ab12cd34/report.pdf", &HashMap::new());
        assert_eq!(info.id, "ab12cd34");
        assert_eq!(info.filename.as_deref(), Some("report.pdf"));
    }

    #[test]
    fn share_info_full_tier_key_uses_the_ledger() {
        let mut records = HashMap::new();
        records.insert(
            "890ad620f2c0b442".to_string(),
            ledger::ShareRecord {
                id: "890ad620f2c0b442".into(),
                name: "vault.txt".into(),
                from: None,
                created_at: 0,
                expires_at: 1_700_000_000,
                downloads: 1,
            },
        );
        let info = share_info("890ad620f2c0b442", &records);
        assert_eq!(info.id, "890ad620f2c0b442");
        assert_eq!(info.filename.as_deref(), Some("vault.txt"));
        assert_eq!(info.expires_at, 1_700_000_000);
    }

    #[test]
    fn share_info_unknown_full_tier_key_has_no_filename() {
        let info = share_info("deadbeefdeadbeef", &HashMap::new());
        assert_eq!(info.id, "deadbeefdeadbeef");
        assert_eq!(info.filename, None);
        assert_eq!(info.expires_at, 0);
    }

    #[test]
    fn gate_enabled_reads_reserved_concurrency() {
        assert!(!gate_enabled(br#"{"ReservedConcurrentExecutions": 0}"#));
        assert!(gate_enabled(br#"{"ReservedConcurrentExecutions": 5}"#));
        // Unparseable/empty output falls back to "enabled", same as before extraction.
        assert!(gate_enabled(b""));
    }

    #[test]
    fn request_item_json_without_pin_matches_the_wire_contract() {
        let item = request_item_json("abc123", 1, 1_700_000_000, None, "encrypted-trust-blob");
        assert_eq!(
            item,
            serde_json::json!({
                "id": {"S": "abc123"},
                "kind": {"S": "request"},
                "uploads_remaining": {"N": "1"},
                "uploads_total": {"N": "1"},
                "expires_at": {"N": "1700000000"},
                "upload_attempts": {"N": "0"},
                "meta": {"S": "encrypted-trust-blob"},
            })
        );
    }

    #[test]
    fn request_item_json_with_pin_adds_pin_hash_and_pin_attempts() {
        let item = request_item_json(
            "abc123",
            3,
            1_700_000_000,
            Some("deadbeefpinhash"),
            "encrypted-trust-blob",
        );
        assert_eq!(
            item,
            serde_json::json!({
                "id": {"S": "abc123"},
                "kind": {"S": "request"},
                "uploads_remaining": {"N": "3"},
                "uploads_total": {"N": "3"},
                "expires_at": {"N": "1700000000"},
                "upload_attempts": {"N": "0"},
                "meta": {"S": "encrypted-trust-blob"},
                "pin_hash": {"S": "deadbeefpinhash"},
                "pin_attempts": {"N": "0"},
            })
        );
    }

    #[test]
    fn request_link_format_is_locked() {
        let link = request_link("https://share.example.com", "abc123", "AAECAwQFBg");
        assert_eq!(link, "https://share.example.com/r/abc123#AAECAwQFBg");
    }

    /// CORE-003: the revoke update-item wire shape — key, expressions, and
    /// values — matches the contract `assets/gate.py` relies on (a bare
    /// `revoked` attribute it can check `"revoked" in item` for).
    #[test]
    fn revoke_update_matches_the_wire_contract() {
        let upd = revoke_update("abc123", 1_700_000_000);
        assert_eq!(upd.key, serde_json::json!({"id": {"S": "abc123"}}));
        assert_eq!(
            upd.update_expression,
            "SET revoked = if_not_exists(revoked, :ts)"
        );
        assert_eq!(
            upd.condition_expression,
            "attribute_exists(id) AND kind = :kind"
        );
        assert_eq!(
            upd.expression_attribute_values,
            serde_json::json!({
                ":ts": {"N": "1700000000"},
                ":kind": {"S": "request"},
            })
        );
    }

    /// CORE-003 idempotence: `SET revoked = if_not_exists(revoked, :ts)`
    /// means a second revoke (with a later timestamp) must not move the
    /// stored value forward — modeling exactly the semantics DynamoDB gives
    /// that expression, the same way `assets/test_gate.py`'s `FakeDdb`
    /// models `if_not_exists(pin_attempts, :z) + :one` for the counters.
    #[test]
    fn revoke_update_is_idempotent_and_keeps_the_first_timestamp() {
        fn apply_if_not_exists_set(
            item: &mut serde_json::Value,
            attr: &str,
            val: &serde_json::Value,
        ) {
            if item.get(attr).is_none() {
                item[attr] = val.clone();
            }
        }

        let mut item = serde_json::json!({"id": {"S": "abc123"}, "kind": {"S": "request"}});

        let first = revoke_update("abc123", 1_000);
        apply_if_not_exists_set(
            &mut item,
            "revoked",
            &first.expression_attribute_values[":ts"],
        );
        assert_eq!(item["revoked"], serde_json::json!({"N": "1000"}));

        let second = revoke_update("abc123", 2_000);
        apply_if_not_exists_set(
            &mut item,
            "revoked",
            &second.expression_attribute_values[":ts"],
        );
        assert_eq!(
            item["revoked"],
            serde_json::json!({"N": "1000"}),
            "a repeat revoke must not slide the timestamp forward"
        );
    }

    /// CORE-003: the condition never inspects `uploads_remaining`,
    /// `expires_at`, `s3_key`, or `revoked` — only that the row exists and is
    /// a request — so revoking a `waiting`, `received`, `failed`/`expired`,
    /// or already-`revoked` row all take the identical, successful path.
    #[test]
    fn revoke_update_condition_does_not_depend_on_request_lifecycle_state() {
        let upd = revoke_update("abc123", 1_000);
        for field in ["uploads_remaining", "expires_at", "s3_key", "revoked"] {
            assert!(
                !upd.condition_expression.contains(field),
                "condition must not gate on {field}: {}",
                upd.condition_expression
            );
        }
        assert!(upd.condition_expression.contains("attribute_exists(id)"));
        assert!(upd.condition_expression.contains("kind = :kind"));
    }

    #[test]
    fn rmeta_to_status_waiting_when_status_absent_or_waiting() {
        let secret = [1u8; 32];
        assert!(matches!(
            rmeta_to_status(r#"{"status":"waiting"}"#, &secret),
            RequestStatus::Waiting
        ));
        // Missing "status" also reads as waiting (the gate's default).
        assert!(matches!(
            rmeta_to_status("{}", &secret),
            RequestStatus::Waiting
        ));
    }

    #[test]
    fn rmeta_to_status_failed_carries_the_reason() {
        let secret = [1u8; 32];
        let status = rmeta_to_status(r#"{"status":"failed","reason":"expired"}"#, &secret);
        assert!(matches!(status, RequestStatus::Failed { reason } if reason == "expired"));
    }

    /// CORE-003: the gate's `/rmeta` reports a revoked request the same way
    /// it reports any other terminal failure (`assets/gate.py`'s
    /// `_rmeta`) — `rmeta_to_status` needs no new branch to carry it through,
    /// but the mapping is locked here so a future refactor can't silently
    /// special-case (and mishandle) "revoked".
    #[test]
    fn rmeta_to_status_revoked_maps_to_failed_with_reason_revoked() {
        let secret = [1u8; 32];
        let status = rmeta_to_status(r#"{"status":"failed","reason":"revoked"}"#, &secret);
        assert!(matches!(status, RequestStatus::Failed { reason } if reason == "revoked"));
    }

    #[test]
    fn rmeta_to_status_received_decrypts_the_filename() {
        let secret = [2u8; 32];
        let name_meta = crypto::encrypt_meta(&secret, br#"{"name":"invoice.pdf"}"#);
        let body = serde_json::json!({
            "status": "received",
            "size": 4096,
            "name_meta": name_meta,
        })
        .to_string();

        let status = rmeta_to_status(&body, &secret);
        match status {
            RequestStatus::Received { name, size } => {
                assert_eq!(name, "invoice.pdf");
                assert_eq!(size, 4096);
            }
            other => panic!("expected Received, got {other:?}"),
        }
    }

    #[test]
    fn rmeta_to_status_received_falls_back_when_name_meta_is_undecryptable() {
        let secret = [3u8; 32];
        let wrong_secret = [4u8; 32];
        let name_meta = crypto::encrypt_meta(&wrong_secret, br#"{"name":"invoice.pdf"}"#);
        let body = serde_json::json!({
            "status": "received",
            "size": 10,
            "name_meta": name_meta,
        })
        .to_string();

        let status = rmeta_to_status(&body, &secret);
        match status {
            RequestStatus::Received { name, size } => {
                assert_eq!(name, "(encrypted)");
                assert_eq!(size, 10);
            }
            other => panic!("expected Received, got {other:?}"),
        }
    }

    #[test]
    fn rmeta_to_status_malformed_json_is_failed_not_a_panic() {
        let secret = [1u8; 32];
        let status = rmeta_to_status("not json", &secret);
        assert!(
            matches!(status, RequestStatus::Failed { reason } if reason == "malformed response from the gate")
        );
    }

    #[test]
    fn decrypt_meta_field_round_trips_and_is_none_on_failure() {
        let secret = [5u8; 32];
        let blob = crypto::encrypt_meta(&secret, br#"{"from":"Alex","msg":"the codes"}"#);
        let v = serde_json::json!({ "meta": blob });

        assert_eq!(
            decrypt_meta_field(&v, "meta", &secret, "from").as_deref(),
            Some("Alex")
        );
        assert_eq!(
            decrypt_meta_field(&v, "meta", &secret, "msg").as_deref(),
            Some("the codes")
        );
        // Wrong key → decrypt fails → None.
        assert_eq!(decrypt_meta_field(&v, "meta", &[9u8; 32], "from"), None);
        // Missing field → None.
        assert_eq!(decrypt_meta_field(&v, "name_meta", &secret, "name"), None);
        // Absent JSON key inside a validly-decrypted blob → None.
        assert_eq!(decrypt_meta_field(&v, "meta", &secret, "desc"), None);
    }

    #[test]
    fn create_request_requires_full_tier() {
        let cfg = SelfHostedConfig {
            bucket: "b".into(),
            region: "us-east-1".into(),
            profile: None,
            endpoint: None,
            table: None,
            gate_url: None, // not full tier
            distribution_id: None,
        };
        let backend = Backend::self_hosted("default", &cfg).unwrap();
        let sh = SelfHosted::from_backend(&backend).unwrap();
        let err = sh
            .create_request(
                CreateRequest {
                    description: "invoice".into(),
                    from: None,
                    message: None,
                    pin: None,
                    expires: Duration::from_secs(86_400),
                    uploads: 1,
                },
                &crate::progress::Silent,
            )
            .unwrap_err();
        assert!(matches!(err, Error::Config(_)));
        assert!(err.to_string().contains("full tier"), "{err}");
    }

    /// CORE-003: `revoke_request` needs the same full-tier gate + table as
    /// `create_request` — proven the same way, before any AWS call is
    /// attempted (there's no table to shell `aws` against otherwise).
    #[test]
    fn revoke_request_requires_full_tier() {
        let cfg = SelfHostedConfig {
            bucket: "b".into(),
            region: "us-east-1".into(),
            profile: None,
            endpoint: None,
            table: None,
            gate_url: None, // not full tier
            distribution_id: None,
        };
        let backend = Backend::self_hosted("default", &cfg).unwrap();
        let sh = SelfHosted::from_backend(&backend).unwrap();
        let err = sh
            .revoke_request("abc123", false, &crate::progress::Silent)
            .unwrap_err();
        assert!(matches!(err, Error::Config(_)));
        assert!(err.to_string().contains("full tier"), "{err}");
    }

    /// CORE-001: `uploads != 1` must fail before DynamoDB or S3. Proven
    /// structurally — this config isn't even full tier, so if the guard
    /// didn't run first the *next* check hit would be the full-tier error,
    /// not this one. `uploads == 1` passing this guard and reaching the
    /// full-tier check instead is already covered by
    /// `create_request_requires_full_tier` above.
    #[test]
    fn create_request_rejects_upload_budgets_other_than_one() {
        let cfg = SelfHostedConfig {
            bucket: "b".into(),
            region: "us-east-1".into(),
            profile: None,
            endpoint: None,
            table: None,
            gate_url: None, // not full tier
            distribution_id: None,
        };
        let backend = Backend::self_hosted("default", &cfg).unwrap();
        let sh = SelfHosted::from_backend(&backend).unwrap();

        for bad in [0u32, 2, 5] {
            let err = sh
                .create_request(
                    CreateRequest {
                        description: "invoice".into(),
                        from: None,
                        message: None,
                        pin: None,
                        expires: Duration::from_secs(86_400),
                        uploads: bad,
                    },
                    &crate::progress::Silent,
                )
                .unwrap_err();
            assert!(matches!(err, Error::Config(_)), "{bad}: {err:?}");
            assert!(
                err.to_string().contains("budget"),
                "expected the upload-budget error (not the full-tier error) for {bad}, got: {err}"
            );
        }
    }

    /// CORE-001: an invalid request PIN must fail before DynamoDB or S3 —
    /// proven the same structural way as the uploads guard above.
    #[test]
    fn create_request_rejects_invalid_pin_before_full_tier_check() {
        let cfg = SelfHostedConfig {
            bucket: "b".into(),
            region: "us-east-1".into(),
            profile: None,
            endpoint: None,
            table: None,
            gate_url: None, // not full tier
            distribution_id: None,
        };
        let backend = Backend::self_hosted("default", &cfg).unwrap();
        let sh = SelfHosted::from_backend(&backend).unwrap();

        for bad_pin in ["123", "1234567", "12a4", ""] {
            let err = sh
                .create_request(
                    CreateRequest {
                        description: "invoice".into(),
                        from: None,
                        message: None,
                        pin: Some(bad_pin.to_string()),
                        expires: Duration::from_secs(86_400),
                        uploads: 1,
                    },
                    &crate::progress::Silent,
                )
                .unwrap_err();
            assert!(matches!(err, Error::Config(_)), "{bad_pin:?}: {err:?}");
            assert!(
                err.to_string().contains("PIN"),
                "expected the PIN error (not the full-tier error) for {bad_pin:?}, got: {err}"
            );
        }
    }

    /// CORE-001: `ShareRequest.pin` gets the same shared validation as the
    /// request path, and it runs before the (pre-existing) full-tier check —
    /// proven the same structural way: this config isn't full tier, so a
    /// tier-check failure here would mean the PIN guard never ran.
    #[test]
    fn share_rejects_invalid_pin_before_the_full_tier_check() {
        let cfg = SelfHostedConfig {
            bucket: "b".into(),
            region: "us-east-1".into(),
            profile: None,
            endpoint: None,
            table: None,
            gate_url: None, // not full tier
            distribution_id: None,
        };
        let backend = Backend::self_hosted("default", &cfg).unwrap();
        let sh = SelfHosted::from_backend(&backend).unwrap();

        // `Share` isn't `Debug` (nothing else has needed it to be), so this
        // matches manually instead of `.unwrap_err()`.
        let result = sh.share(
            ShareRequest {
                // Never opened: the PIN guard rejects before the path is
                // even read.
                input: NamedInput::from_path("/nonexistent/dove-core-test-fixture.txt"),
                expires: Duration::from_secs(3600),
                encrypt: false,
                downloads: None,
                pin: Some("12".into()), // too short
                from: None,
                message: None,
            },
            &crate::progress::Silent,
        );
        let err = match result {
            Err(e) => e,
            Ok(_) => panic!("expected the PIN guard to reject a too-short PIN"),
        };
        assert!(matches!(err, Error::Config(_)));
        assert!(err.to_string().contains("PIN"), "{err}");
    }

    /// CORE-005 pt2: `TempFile::create` chmods before any bytes are written —
    /// proven for both shapes this task stages (ciphertext via
    /// `crypto::encrypt`, plaintext via `io::copy`) since both go through the
    /// same guard.
    #[cfg(unix)]
    #[test]
    fn temp_file_is_created_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "dove-core-test-mode-{}-{:?}.tmp",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);

        let (guard, _file) = TempFile::create(path.clone()).unwrap();
        let mode = std::fs::metadata(guard.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    /// Cleanup on success: once the guard is dropped (mirroring what happens
    /// right after `put_file` returns in `share`/`share_full`), the temp file
    /// is gone.
    #[test]
    fn temp_file_is_removed_on_drop_after_success() {
        let path = std::env::temp_dir().join(format!(
            "dove-core-test-success-{}-{:?}.tmp",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);

        let (guard, _file) = TempFile::create(path.clone()).unwrap();
        assert!(path.exists());
        drop(guard);
        assert!(!path.exists(), "TempFile::drop must remove the file");
    }

    /// A repeat drop-equivalent (removing an already-removed path) must not
    /// panic — the guard's cleanup is idempotent, so a caller that also
    /// removes the file early (as `share`/`share_full` do via `drop(guard)`
    /// right after `put_file`) never double-fails.
    #[test]
    fn temp_file_drop_after_the_file_is_already_gone_is_a_silent_no_op() {
        let path = std::env::temp_dir().join(format!(
            "dove-core-test-idempotent-{}-{:?}.tmp",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);

        let (guard, _file) = TempFile::create(path.clone()).unwrap();
        std::fs::remove_file(&path).unwrap(); // simulate an early manual removal
        drop(guard); // must not panic on the resulting NotFound
        assert!(!path.exists());
    }

    /// A reader that fails partway through, driven through the exact shape
    /// `share_full`'s encrypt closure uses (`TempFile::create` then
    /// `crypto::encrypt`, returning early via `?` on failure): proves the
    /// Drop guard cleans up the ciphertext even when `crypto::encrypt` itself
    /// errors — the leak `CORE-005-design.md` calls out (the old manual
    /// `remove_file` ran only after `put_file`, never on this early return).
    #[test]
    fn ciphertext_temp_file_is_removed_after_encrypt_fails_mid_stream() {
        let path = std::env::temp_dir().join(format!(
            "dove-core-test-encrypt-fail-{}-{:?}.tmp",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);

        let result: Result<()> = (|| {
            let (guard, file) = TempFile::create(path.clone())?;
            let reader = FailAfter { sent: 0, limit: 10 };
            crypto::encrypt(
                &[7u8; 32],
                crypto::DEFAULT_CHUNK,
                reader,
                BufWriter::new(file),
            )
            .map_err(|e| Error::Other(e.to_string()))?;
            drop(guard); // unreachable: encrypt above always errors first
            Ok(())
        })();

        assert!(result.is_err(), "the injected reader must fail the encrypt");
        assert!(
            !path.exists(),
            "the Drop guard must clean up the ciphertext temp file even on an encrypt failure"
        );
    }

    /// Same proof for the new no-encrypt Reader-staging cell: `io::copy`
    /// failing partway through must still leave no plaintext temp file
    /// behind.
    #[test]
    fn plaintext_temp_file_is_removed_after_staging_fails_mid_stream() {
        let path = std::env::temp_dir().join(format!(
            "dove-core-test-stage-fail-{}-{:?}.tmp",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);

        let result: Result<()> = (|| {
            let (guard, file) = TempFile::create(path.clone())?;
            let mut reader: Box<dyn Read> = Box::new(FailAfter { sent: 0, limit: 10 });
            std::io::copy(&mut reader, &mut BufWriter::new(file))
                .map_err(|e| Error::Other(format!("staging the input: {e}")))?;
            drop(guard); // unreachable: io::copy above always errors first
            Ok(())
        })();

        assert!(result.is_err(), "the injected reader must fail the copy");
        assert!(
            !path.exists(),
            "the Drop guard must clean up the plaintext temp file even on a staging failure"
        );
    }

    /// The new no-encrypt Reader-staging cell (CORE-005 pt2's only new temp
    /// file) preserves bytes exactly and is mode 0600, same as the
    /// ciphertext staging above.
    #[cfg(unix)]
    #[test]
    fn plaintext_staging_preserves_reader_bytes_and_is_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "dove-core-test-stage-ok-{}-{:?}.tmp",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);
        let data = b"hello dove reader input".to_vec();

        let (guard, file) = TempFile::create(path.clone()).unwrap();
        {
            let mut writer = BufWriter::new(file);
            std::io::copy(&mut &data[..], &mut writer).unwrap();
        }
        let mode = std::fs::metadata(guard.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read(guard.path()).unwrap(), data);

        drop(guard);
        assert!(!path.exists());
    }

    /// `open_input_reader` is the seam a `Path` and a `Reader` both flow
    /// through before staging — proving it round-trips a `Reader`'s bytes
    /// unchanged (a `Path`'s equivalence is already exercised by every
    /// existing path-based share test, which this task leaves unregressed).
    #[test]
    fn open_input_reader_passes_a_reader_body_through_unchanged() {
        let data = b"stream bytes, unchanged".to_vec();
        let body = InputBody::Reader {
            reader: Box::new(std::io::Cursor::new(data.clone())),
            len: Some(data.len() as u64),
        };
        let mut reader = open_input_reader(body).unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, data);
    }

    /// CORE-005 pt3 acceptance #1 (path/reader byte-compat), at the
    /// convergence seam: `open_input_reader` resolves a `Path` body into
    /// `File::open`, exactly as `crypto::encrypt` sees it today; feeding both
    /// a `Path` body and an equivalent `Reader` body through it (then
    /// `crypto::encrypt`) proves the two kinds converge onto the identical
    /// `Read` seam. The full encrypt→decrypt round trip across several sizes
    /// (including a multi-chunk one) lives in the integration test
    /// `tests/reader_path_byte_compat.rs`, driven directly against the public
    /// `crypto` API (mirroring this exact seam) since `open_input_reader`
    /// itself is private to this module; this test complements it by proving
    /// the *resolution step* is identical for both kinds, not just that a
    /// Reader round-trips alone (already shown above).
    #[test]
    fn open_input_reader_resolves_path_and_reader_to_equivalent_byte_sources() {
        let data = b"the same bytes, whether a path or a reader supplied them".to_vec();
        let path = std::env::temp_dir().join(format!(
            "dove-core-test-open-input-reader-path-{}-{:?}.tmp",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, &data).unwrap();

        let mut from_path = Vec::new();
        open_input_reader(InputBody::Path(path.clone()))
            .unwrap()
            .read_to_end(&mut from_path)
            .unwrap();
        let _ = std::fs::remove_file(&path);

        let mut from_reader = Vec::new();
        open_input_reader(InputBody::Reader {
            reader: Box::new(std::io::Cursor::new(data.clone())),
            len: Some(data.len() as u64),
        })
        .unwrap()
        .read_to_end(&mut from_reader)
        .unwrap();

        assert_eq!(from_path, data);
        assert_eq!(from_reader, data);
        assert_eq!(
            from_path, from_reader,
            "a Path body and an equivalent Reader body must resolve to identical bytes"
        );
    }

    /// CORE-005 pt3 acceptance #2: the full-tier object key is `share_id`
    /// alone — never the filename — regardless of whether the input was a
    /// `Path` or a `Reader`. `share_full` itself can't be exercised end to
    /// end without AWS credentials and a live gate/DynamoDB/S3 round trip
    /// (the same reason `create_request_requires_full_tier` and friends above
    /// stop at the pure/guard layer), so this proves the invariant at its
    /// pure core: `full_tier_object_key`'s signature takes only a share id —
    /// there is no filename/body parameter for a Reader input's display name
    /// to reach, so the invariant holds by construction, not merely by
    /// observed behavior on one input.
    #[test]
    fn full_tier_object_key_is_name_free_regardless_of_input_kind() {
        let share_id = "890ad620f2c0b442";
        assert_eq!(full_tier_object_key(share_id), share_id);

        // A Reader input carrying a deliberately identifying filename: even
        // handed a `NamedInput` whose name screams "put me in the key", the
        // derivation never sees it — `full_tier_object_key` has nowhere to
        // receive it.
        let reader_input = NamedInput::stream(
            "this-name-must-never-appear-in-the-object-key.pdf".to_string(),
            Box::new(std::io::Cursor::new(b"payload".to_vec())),
            Some(7),
        );
        let key = full_tier_object_key(share_id);
        assert_eq!(key, share_id);
        assert!(
            !key.contains(&reader_input.filename),
            "the full-tier object key must never incorporate the reader input's filename"
        );
    }

    /// CORE-005 pt3 acceptance #4 (progress honesty, upload phase): whatever
    /// a `Reader` input declares as `len` — unknown (`None`), correct, or
    /// even a wrong `Some(n)` that lies about the real byte count — the
    /// plaintext temp file `share`'s no-encrypt Reader-staging cell writes
    /// (the exact file `s3::put_file` later sizes via `File::metadata()?.len()`,
    /// `src/s3.rs`) always ends up the real size of what was actually read.
    /// Upload progress can therefore never be fabricated from a stale or
    /// absent declared length — only the bytes actually staged on disk drive
    /// it, for every declared `len` shape.
    #[test]
    fn staged_temp_file_size_reflects_actual_bytes_not_the_declared_len() {
        let data = b"progress must be honest, not guessed from a claimed length".to_vec();

        for (label, declared_len) in [
            ("unknown", None),
            ("correct", Some(data.len() as u64)),
            ("wrong-lie-too-big", Some(999_999)),
            // The dangerous direction: a declared len SMALLER than reality. If a
            // future regression ever bounded the copy by `len` (e.g.
            // `reader.take(len)`), THIS is the case that would catch it — the
            // "too-big" case can't, since a `.take(999_999)` on 58 bytes EOFs
            // first and behaves like an unbounded copy.
            ("wrong-lie-too-small", Some(5)),
        ] {
            let path = std::env::temp_dir().join(format!(
                "dove-core-test-honest-progress-{label}-{}-{:?}.tmp",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_file(&path);

            // Mirrors the exact no-encrypt Reader-staging cell in `share()`:
            // destructure an `InputBody::Reader` (carrying `declared_len`,
            // exactly like a real caller-supplied stream would) and copy it
            // the same way `std::io::copy(&mut reader, &mut BufWriter::new(file))`
            // does there — `declared_len` itself is never read by the copy,
            // which is precisely the property under test.
            let (guard, file) = TempFile::create(path.clone()).unwrap();
            let body = InputBody::Reader {
                reader: Box::new(std::io::Cursor::new(data.clone())),
                len: declared_len,
            };
            let InputBody::Reader { mut reader, .. } = body else {
                unreachable!("just constructed as Reader")
            };
            std::io::copy(&mut reader, &mut BufWriter::new(file)).unwrap();

            // The real, on-disk size — what `s3::put_file` reads via
            // `File::metadata()?.len()` — matches the actual bytes staged,
            // never the (possibly absent, possibly wrong) declared `len`.
            let staged_size = std::fs::metadata(guard.path()).unwrap().len();
            assert_eq!(
                staged_size,
                data.len() as u64,
                "declared_len case '{label}' ({declared_len:?}): staged size must be the real \
                 byte count, not the declared length"
            );

            drop(guard);
            assert!(!path.exists());
        }
    }

    /// CORE-005 pt3 acceptance #4 (progress honesty, read/encrypt/stage
    /// phase): `share`/`share_full`'s only progress signal while reading the
    /// input is a named step (`progress.step("encrypting")` /
    /// `.done("encrypting")`) — neither ever calls `progress.bytes(...)`
    /// during that phase, which would require guessing a percentage against a
    /// total an unknown-length `Reader` doesn't have. A structural
    /// (source-scanning) check, in the same spirit as `tests/no_io.rs`'s
    /// terminal-I/O guard: this pins that the *absence* of a fabricated byte
    /// total here is deliberate honest behavior, not an oversight a future
    /// edit could silently reintroduce. (`progress.bytes` legitimately exists
    /// elsewhere in this file — e.g. `CountingReader` for `get`/
    /// `collect_request`, which always has a real total — so the check is
    /// scoped to just these two functions' bodies, not the whole file.)
    #[test]
    fn share_and_share_full_report_a_step_not_a_fabricated_byte_total() {
        let src = include_str!("self_hosted.rs");
        for needle in ["fn share_full(", "fn share("] {
            let body = extract_rust_fn(src, needle);
            assert!(
                !body.contains("progress.bytes("),
                "{needle}: the read/encrypt/stage phase must not report a byte total — an \
                 unknown-length Reader has none to report honestly"
            );
        }
        // And `share_full`'s encrypt/stage phase does report *something*
        // honest — a step, not silence and not a fake percentage.
        let share_full_body = extract_rust_fn(src, "fn share_full(");
        assert!(
            share_full_body.contains(r#"progress.step("encrypting")"#),
            "share_full must report the encrypt/stage phase as a step"
        );
        assert!(share_full_body.contains(r#"progress.done("encrypting")"#));
    }

    /// Extract a Rust function's body (its opening `{` through the matching
    /// closing `}`, inclusive) given the exact text of its signature start
    /// (e.g. `"fn share_full("`). Byte-level brace counting, not
    /// string-literal-aware — safe here because every brace pair this scans
    /// across inside a string or macro (`format!("{gate}/...")`,
    /// `serde_json::json!({...})`) opens and closes without ever dipping
    /// below the depth recorded at entry, so it still finds the function's
    /// true end. Mirrors `tests/browser_crypto_compat.rs`'s `extract_fn` for
    /// JS, adapted to a `fn name(` needle instead of `function name(`.
    fn extract_rust_fn(src: &str, needle: &str) -> String {
        let start = src
            .find(needle)
            .unwrap_or_else(|| panic!("{needle} not found in self_hosted.rs"));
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
            assert!(i < bytes.len(), "unbalanced braces extracting {needle}");
        }
    }

    /// A `Read` impl that succeeds for the first `limit` bytes (returned one
    /// byte at a time, worst case for chunked readers) and then errors — used
    /// to prove the `TempFile` guard's Drop cleans up on a mid-stream
    /// failure, in both the encrypt (`crypto::encrypt`) and stage
    /// (`io::copy`) shapes.
    struct FailAfter {
        sent: usize,
        limit: usize,
    }
    impl Read for FailAfter {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.sent >= self.limit {
                return Err(std::io::Error::other("forced failure for a cleanup test"));
            }
            if buf.is_empty() {
                return Ok(0);
            }
            buf[0] = 0;
            self.sent += 1;
            Ok(1)
        }
    }

    #[test]
    fn gate_function_rejects_a_config_with_no_gate() {
        let cfg = SelfHostedConfig {
            bucket: "b".into(),
            region: "us-east-1".into(),
            profile: None,
            endpoint: None,
            table: None,
            gate_url: None, // not full tier
            distribution_id: None,
        };
        let backend = Backend::self_hosted("default", &cfg).unwrap();
        let sh = SelfHosted::from_backend(&backend).unwrap();
        let err = sh.gate_disable().unwrap_err();
        assert_eq!(
            err.to_string(),
            "this config has no gate — it isn't full tier (`dove provision full`)"
        );
    }
}
