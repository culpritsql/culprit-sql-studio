//! Portable statement error, warning, and retry counters.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StatementOutcomeCounts {
    pub errors: Option<String>,
    pub warnings: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub retries: Option<StatementRetryCounts>,
}

impl StatementOutcomeCounts {
    pub fn is_recorded(&self) -> bool {
        self.errors.is_some() || self.warnings.is_some() || self.retries.is_some()
    }
}

/// Native retry attempts recorded for one statement population. A call can retry more than once.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StatementRetryCounts {
    pub total: Option<String>,
    pub conflicts: Option<String>,
    pub read_restarts: Option<String>,
}

impl StatementRetryCounts {
    pub fn recorded(total: Option<String>, conflicts: Option<String>, read_restarts: Option<String>) -> Option<Self> {
        if total.is_none() && conflicts.is_none() && read_restarts.is_none() {
            return None;
        }
        if let Some(total) = total.as_ref() {
            let known = [&conflicts, &read_restarts]
                .into_iter()
                .flatten()
                .try_fold(0u64, |sum, count| sum.checked_add(count.parse().ok()?))?;
            if known > total.parse::<u64>().ok()? {
                return None;
            }
        }
        Some(Self { total, conflicts, read_restarts })
    }
}
