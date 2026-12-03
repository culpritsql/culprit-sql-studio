//! A native statement counter point retains its exact identity and reset qualification without copying raw rows.
use crate::{MeasurementScope, ResetMarker, SourceState, TemporaryWorkExplanation, telemetry::NativeQueryIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct StatementRetryCounts {
    pub total: Option<String>,
    pub conflicts: Option<String>,
    pub read_restarts: Option<String>,
}

impl StatementRetryCounts {
    pub(crate) fn recorded(
        total: Option<String>,
        conflicts: Option<String>,
        read_restarts: Option<String>,
    ) -> Option<Self> {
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

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct StatementWorkReport {
    pub source: String,
    pub context: Option<Box<crate::telemetry::NativeReadContext>>,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<StatementWorkEntry>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct StatementWorkEntry {
    pub source: String,
    pub observation_key: String,
    pub identity: NativeQueryIdentity,
    /// The population declared by this native point, independent from the member that read it.
    pub scope: MeasurementScope,
    pub observed_at: String,
    pub reset: ResetMarker,
    pub work: Vec<TemporaryWorkExplanation>,
    pub outcomes: StatementOutcomeCounts,
    pub outcome_metrics: Vec<crate::Metric>,
}
