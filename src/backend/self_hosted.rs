//! The self-hosted backend: your own S3 bucket (and, full tier, your own
//! DynamoDB table + access-gate). Config-only at construction — no secrets
//! load, no network call — so building a `SelfHosted` can never fail on I/O;
//! only the lazily-built [`Store`] touches credentials or the network.

// `store()` is unused until the next task fills in the operation bodies.
#![allow(dead_code)]

use crate::config::{Backend, SelfHostedConfig};
use crate::error::{Error, Result};
use crate::progress::Progress;
use crate::s3::Store;
use crate::transfer::*;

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

    fn store(&self) -> Result<Store> {
        Store::new(
            &self.cfg.bucket,
            &self.cfg.region,
            self.cfg.endpoint.as_deref(),
        )
        .map_err(|e| Error::Aws(e.to_string()))
    }
}

impl Transfer for SelfHosted {
    fn share(&self, _req: ShareRequest, _progress: &dyn Progress) -> Result<Share> {
        Err(Error::Other("share not yet extracted".into()))
    }

    fn get(&self, _req: GetRequest, _progress: &dyn Progress) -> Result<Fetched> {
        Err(Error::Other("get not yet extracted".into()))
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
}
