//! Portable YugabyteDB statement retry wire counts.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Native retry attempts recorded for one statement population. A call can retry more than once.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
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

#[cfg(test)]
#[test]
fn export_bindings_reports() {
    let Some(directory) = std::env::var_os("TS_RS_EXPORT_DIR") else { return };
    let config = ts_rs::Config::from_env().with_out_dir(directory);
    StatementRetryCounts::export(&config).unwrap();
}
