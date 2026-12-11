//! Query-only archive configuration has no source inventory, workspace, ingestion or staging dependencies.
use super::*;
use culprit_auth::{ConfiguredCredentials, CredentialProfile, CredentialProfileRegistry};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io::Read, path::Path};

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
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .map_err(|_| invalid())?
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| invalid())?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(invalid());
        }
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

#[cfg(test)]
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
        use std::os::unix::fs::{FileTypeExt, symlink};
        use std::time::Duration;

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
        assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        let fifo_for_call = fifo.clone();
        let fifo_for_unblock = fifo.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let _ = tx.send(EvidenceConfig::from_file(&fifo_for_call));
        });
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(Err(_)) => {
                let _ = handle.join();
                assert!(std::fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
            }
            Ok(Ok(_)) => panic!("a FIFO must be refused"),
            Err(_) => {
                let _ = std::fs::OpenOptions::new().read(true).write(true).open(&fifo_for_unblock);
                let _ = handle.join();
                panic!("from_file blocked on a FIFO with no writer");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }
}
