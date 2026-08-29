//! A local record of the requests this machine created — the sibling of
//! `ledger.rs`, but for `dove request` instead of `dove share`. The gate only
//! ever sees the request id and ciphertext; it can't tell you what you asked
//! for or how to decrypt it. So dove keeps a private map here
//! (`~/.config/dove/requests.json`) holding the description **and the
//! fragment** — the decryption key — so `dove requests` and `dove requests
//! get` can list and later collect what comes in. Because this file holds a
//! secret (the share ledger doesn't), it's locked to 0600 after every write,
//! mirroring `secrets.rs`.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestRecord {
    pub id: String,
    /// The decryption key (hex): kept locally so the requester can decrypt
    /// whatever the other side uploads. Never sent to the server.
    pub fragment: String,
    pub description: String,
    pub created_at: u64,
}

/// Record (or replace) a request in the local ledger.
pub fn record(rec: RequestRecord) -> Result<()> {
    let path = requests_path()?;
    let mut all = load_from(&path).unwrap_or_default();
    all.retain(|r| r.id != rec.id);
    all.push(rec);
    save_to(&path, &all)
}

/// All requests this machine created — what `dove requests` shows.
pub fn all() -> Vec<RequestRecord> {
    requests_path()
        .ok()
        .and_then(|p| load_from(&p).ok())
        .unwrap_or_default()
}

/// One request by id, if this machine created it — `dove requests get`.
pub fn get(id: &str) -> Option<RequestRecord> {
    all().into_iter().find(|r| r.id == id)
}

/// Drop a request from the ledger.
pub fn remove(id: &str) -> Result<()> {
    let path = requests_path()?;
    let mut all = load_from(&path).unwrap_or_default();
    all.retain(|r| r.id != id);
    save_to(&path, &all)
}

fn load_from(path: &Path) -> Result<Vec<RequestRecord>> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).context("parsing the dove requests ledger"),
        Err(_) => Ok(Vec::new()), // no ledger yet
    }
}

fn save_to(path: &Path, all: &[RequestRecord]) -> Result<()> {
    std::fs::create_dir_all(path.parent().unwrap())?;
    let text = serde_json::to_string_pretty(all).context("serializing the dove requests ledger")?;
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
    set_private(path)
}

/// Lock the requests file down to the owner (0600) on Unix — it holds
/// decryption keys, unlike the share ledger.
#[cfg(unix)]
fn set_private(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod 600 {}", path.display()))
}
#[cfg(not(unix))]
fn set_private(_path: &Path) -> Result<()> {
    Ok(())
}

fn requests_path() -> Result<PathBuf> {
    if let Ok(x) = std::env::var("XDG_CONFIG_HOME") {
        if !x.is_empty() {
            return Ok(PathBuf::from(x).join("dove/requests.json"));
        }
    }
    let home = std::env::var("HOME").map_err(|_| anyhow::anyhow!("HOME is not set"))?;
    Ok(PathBuf::from(home).join(".config/dove/requests.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Drives `load_from`/`save_to` directly against a unique temp path so
    /// the test is deterministic and parallel-safe: no `HOME`/`XDG_CONFIG_HOME`
    /// mutation, no shared real ledger file. The record/all/get/remove logic
    /// exercised here (dedup-by-id on write, filter-by-id on remove) is the
    /// exact logic those public functions run — they just resolve the path
    /// from the environment instead of a test-supplied one.
    #[test]
    fn round_trips_records_through_load_and_save() {
        let dir = std::env::temp_dir().join(format!("dove-req-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("requests.json");

        let a = RequestRecord {
            id: "aaa".into(),
            fragment: "deadbeef".into(),
            description: "invoice".into(),
            created_at: 1_000,
        };
        let b = RequestRecord {
            id: "bbb".into(),
            fragment: "cafebabe".into(),
            description: "vacation photo".into(),
            created_at: 2_000,
        };

        // record two (dedup-by-id, like `record()`)
        let mut recorded = load_from(&path).unwrap();
        assert!(recorded.is_empty(), "fresh ledger starts empty");
        recorded.retain(|r| r.id != a.id);
        recorded.push(a.clone());
        save_to(&path, &recorded).unwrap();

        let mut recorded = load_from(&path).unwrap();
        recorded.retain(|r| r.id != b.id);
        recorded.push(b.clone());
        save_to(&path, &recorded).unwrap();

        // all() returns both
        let everything = load_from(&path).unwrap();
        assert_eq!(everything.len(), 2);

        // get(id) returns the right one, including the fragment
        let got_a = everything.iter().find(|r| r.id == a.id).unwrap();
        assert_eq!(got_a.fragment, "deadbeef");
        assert_eq!(got_a.description, "invoice");
        assert_eq!(got_a.created_at, 1_000);
        let got_b = everything.iter().find(|r| r.id == b.id).unwrap();
        assert_eq!(got_b.fragment, "cafebabe");

        // remove drops one
        let mut remaining = load_from(&path).unwrap();
        remaining.retain(|r| r.id != a.id);
        save_to(&path, &remaining).unwrap();
        let remaining = load_from(&path).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, b.id);

        // the fragment key means this file must be private
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
