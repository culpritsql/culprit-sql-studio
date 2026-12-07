//! Static assignments and explicit source/recovery/target dependencies; configuration contains no credentials.
use crate::recovery_config::RecoveryConfig;
use culprit_auth::CredentialProfile;
use culprit_core::{Result, telemetry::*};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
};

pub use super::file_feeds::FileFeedConfig;
pub use culprit_store_registry::TargetConfig;

pub(super) type CollectionKey = (String, String, String);
pub(super) fn collection_key(
    connection: &str,
    subject: &CollectionSubject,
    collection: TelemetryCollection,
) -> Result<CollectionKey> {
    Ok((
        connection.into(),
        subject.assignment_key(connection)?,
        serde_json::to_string(&collection).map_err(|_| invalid())?,
    ))
}

const MAX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorConfig {
    #[serde(default)]
    pub file_feeds: Vec<FileFeedConfig>,
    pub pipeline: String,
    pub shard: String,
    pub workspace: PathBuf,
    pub state: PathBuf,
    pub inventory: FleetInventory,
    #[serde(default)]
    pub monitoring: MonitoringPolicy,
    pub credentials: BTreeMap<String, CredentialProfile>,
    #[serde(default)]
    pub source_credentials: BTreeMap<String, String>,
    pub recovery: RecoveryConfig,
    pub target: TargetConfig,
    pub limits: OutboxLimits,
    pub health_listen: std::net::SocketAddr,
}
impl CollectorConfig {
    pub fn from_file(path: &Path) -> Result<Self> {
        let mut bytes = Vec::new();
        crate::private_fs::open_regular(path)
            .map_err(|_| invalid())?
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| invalid())?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(invalid());
        }
        let config: Self = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        config.validate()?;
        Ok(config)
    }
    pub fn validate(&self) -> Result<()> {
        self.monitoring.validate(&self.inventory, &self.shard)?;
        super::file_feeds::validate_assignments(self)?;
        for target in self.inventory.targets.iter().filter(|target| target.shard == self.shard) {
            for schedule in &target.schedules {
                let budget = &schedule.budget;
                // Refuse captures that cannot fit the archive contract before spending source work.
                if u64::from(budget.page_rows) * u64::from(budget.max_pages)
                    > culprit_evidence::delivery::contract::MAX_RANGE_RECORDS as u64
                {
                    return Err(invalid());
                }
            }
        }
        if !self.workspace.is_absolute()
            || !self.state.is_absolute()
            || self.workspace.components().any(|part| matches!(part, std::path::Component::ParentDir))
            || self.state.components().any(|part| matches!(part, std::path::Component::ParentDir))
            || self.workspace.starts_with(&self.state)
            || self.state.starts_with(&self.workspace)
            || !self.limits.is_valid()
        {
            return Err(invalid());
        }
        Ok(())
    }
}

fn invalid() -> culprit_core::Error {
    DeliveryProblem::InvalidContract.error()
}
