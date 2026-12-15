//! Query-only archive configuration has no source inventory, workspace, ingestion or staging dependencies.
use super::*;
use culprit_auth::{ConfiguredCredentials, CredentialProfile, CredentialProfileRegistry};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceConfig {
    pub pipeline: String,
    pub shard: String,
    pub credentials: BTreeMap<String, CredentialProfile>,
    pub recovery: crate::recovery_config::RecoveryConfig,
    pub warehouse: EvidenceStoreConfig,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceStoreConfig {
    pub provider: String,
    pub options: serde_json::Value,
    pub credential: String,
}

impl EvidenceConfig {
    pub fn from_file(path: &Path) -> Result<Self> {
        let bytes =
            culprit_admission::durable_fs::read_regular_bounded(path, MAX_CONFIG_BYTES).map_err(|_| invalid())?;
        serde_json::from_slice(&bytes).map_err(|_| invalid())
    }

    pub fn credentials(&self, providers: &CredentialProfileRegistry) -> Result<ConfiguredCredentials> {
        let mut selected = BTreeMap::new();
        for name in [&self.recovery.credential, &self.warehouse.credential] {
            let profile = self.credentials.get(name).ok_or_else(invalid)?;
            selected.insert(name.clone(), profile.clone());
        }
        ConfiguredCredentials::with_providers(&selected, providers)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    const CONFIG: &str = r#"{
        "pipeline": "pipe",
        "shard": "one",
        "credentials": { "main": { "kind": "password-environment", "username": "reader", "variable": "CULPRIT_TEST_PASSWORD" } },
        "recovery": { "provider": "local", "credential": "main" },
        "warehouse": { "provider": "local", "options": {}, "credential": "main" }
    }"#;

    fn temp(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("culprit-evidence-config-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn evidence_config_refuses_a_symlink_or_fifo_without_reading_it() {
        use culprit_admission::durable_fs::test_support::{call_nonblocking, make_fifo};
        use std::os::unix::fs::{FileTypeExt, symlink};

        let dir = temp("unsafe");
        let regular = dir.join("regular.json");
        std::fs::write(&regular, CONFIG).unwrap();
        assert!(EvidenceConfig::from_file(&regular).is_ok(), "a regular config file still loads");

        let outside = temp("outside");
        let secret = outside.join("secret.json");
        std::fs::write(&secret, CONFIG).unwrap();
        let linked = dir.join("linked.json");
        symlink(&secret, &linked).unwrap();
        assert!(EvidenceConfig::from_file(&linked).is_err(), "a symlink must not be followed");
        assert_eq!(std::fs::read(&secret).unwrap(), CONFIG.as_bytes());

        let fifo = dir.join("config.fifo");
        make_fifo(&fifo);
        let config_path = fifo.clone();
        let result = call_nonblocking(&fifo, move || EvidenceConfig::from_file(&config_path));
        assert!(result.is_err(), "a FIFO must be refused");
        assert!(std::fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }
}
