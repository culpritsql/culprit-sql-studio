//! Match projected space entries against their original exact SQL Server allocation observations.
use std::collections::BTreeMap;

use culprit_model::{FileKind, Result, locate_error, resources::FileScope, t};
use culprit_protocol::CollectionStop;

use super::OperationalSpace;

/// Borrowed fields of a projected space entry used to verify its native allocation origin.
pub struct ProjectedSpace<'a> {
    pub origin: Option<(&'a str, &'a str)>,
    pub kind: FileKind,
    pub scope: FileScope,
    pub total_bytes: f64,
    pub used_bytes: f64,
    pub limit_bytes: Option<f64>,
    pub growth_enabled: Option<bool>,
    pub reuse_wait: Option<&'a str>,
}

/// The active chart is a projection; an attached origin must still identify its original exact allocation.
pub struct AllocationEvidence<'a> {
    spaces: BTreeMap<(&'a str, &'a str), &'a OperationalSpace>,
}

impl<'a> AllocationEvidence<'a> {
    pub fn from_spaces(
        spaces: BTreeMap<(&'a str, &'a str), &'a OperationalSpace>,
        projected: impl IntoIterator<Item = ProjectedSpace<'a>>,
    ) -> Result<Self> {
        let evidence = Self { spaces };
        for space in projected {
            if let Some((source, key)) = space.origin
                && evidence.lookup(source, key).is_none_or(|native| !matches_projection(native, &space))
            {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
        }
        Ok(evidence)
    }

    pub fn lookup(&self, source: &str, key: &str) -> Option<&'a OperationalSpace> {
        self.spaces.get(&(source, key)).copied()
    }
}

fn matches_projection(native: &OperationalSpace, projected: &ProjectedSpace<'_>) -> bool {
    let bytes = |value: &Option<String>| value.as_deref().and_then(|value| value.parse::<u64>().ok()).map(|v| v as f64);
    native.kind == projected.kind
        && native.scope == projected.scope
        && bytes(&native.total_bytes) == Some(projected.total_bytes)
        && bytes(&native.used_bytes) == Some(projected.used_bytes)
        && bytes(&native.limit_bytes) == projected.limit_bytes
        && native.growth_enabled == projected.growth_enabled
        && native.reuse_wait.as_deref() == projected.reuse_wait
}

/// Shared tempdb log points stay independent of data-file allocations, application SQL and transaction owners.
pub fn tempdb_log_free_bytes(space: &OperationalSpace) -> Option<String> {
    let total = space.total_bytes.as_deref()?.parse::<u64>().ok()?;
    let used = space.used_bytes.as_deref()?.parse::<u64>().ok()?;
    total.checked_sub(used).map(|free| free.to_string())
}

pub fn tempdb_log_explanation(space: &OperationalSpace) -> String {
    let investigation = match space.reuse_wait.as_deref() {
        Some("ACTIVE_TRANSACTION") => t!("view.storage.temp_log.active"),
        Some("CHECKPOINT") => t!("view.storage.temp_log.checkpoint"),
        Some("NOTHING") => t!("view.storage.temp_log.nothing"),
        _ => t!("view.storage.temp_log.other"),
    };
    [t!("view.storage.population.temp_log"), t!("view.storage.temp_log.limit"), investigation].join(" ")
}
