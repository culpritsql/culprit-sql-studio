//! A census is an observed native population, never a diagnosis or a transport-connection count.
use crate::{ActivityPopulation, DiagnosticEvidenceRef, NativeReadContext};
use culprit_model::{ActivityKey, ActivityScopeBasis, MeasurementScope, SourceOutcome, StateSourceCoverage};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The source owner qualifies each original session against its completion clock and reported label policy.
#[derive(Debug, PartialEq, Eq)]
pub enum RecentClientDisposition {
    Recent,
    OutsideWindow,
    Excluded,
    Unknown,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct SessionCensusField {
    pub key: String,
    pub label: String,
    pub value: Option<String>,
}

impl SessionCensusField {
    pub fn text(key: &str, label: String, value: Option<String>) -> Self {
        Self { key: key.into(), label, value }
    }

    pub fn number(key: &str, label: String, value: Option<&str>) -> Self {
        Self::text(key, label, value.map(|value| culprit_model::format::digits(value.to_owned())))
    }

    /// Keep a session total exact even above u64. A missing, negative or overflowing member withholds that total.
    pub fn total<'a>(key: &str, label: String, values: impl IntoIterator<Item = Option<&'a str>>) -> Self {
        let mut values = values.into_iter();
        let total = values.next().flatten().and_then(|first| {
            values.try_fold(first.parse::<u128>().ok()?, |total, value| total.checked_add(value?.parse().ok()?))
        });
        Self::number(key, label, total.map(|total| total.to_string()).as_deref())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct SessionCensusEntry {
    pub activity: ActivityKey,
    pub reference: Option<DiagnosticEvidenceRef>,
    pub scope: ActivityScopeBasis,
    pub idle: bool,
    pub title: String,
    pub state: String,
    pub fields: Vec<SessionCensusField>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct SessionCensusReport {
    pub context: NativeReadContext,
    pub observed_at: String,
    pub scope: MeasurementScope,
    pub population: ActivityPopulation,
    pub native_source: StateSourceCoverage,
    pub sources: Vec<SourceOutcome>,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub observed_sessions: u32,
    pub observed_requests: u32,
    pub observed_active_sessions: u32,
    pub observed_blocked_sessions: u32,
    pub presented_rows: u32,
    pub read_complete: bool,
    pub entries_limited: bool,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<SessionCensusEntry>,
    pub client_groups: SessionCensusClientGroups,
    pub recent_clients: SessionCensusRecentClients,
}

/// Exact labels from one native session population. Equality is grouping, never authenticated application ownership.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct SessionClientGroupKey {
    pub database: SessionClientDatabase,
    pub host: Option<String>,
    pub application: Option<String>,
    pub library: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct SessionCensusClientGroup {
    pub key: SessionClientGroupKey,
    pub observed_sessions: u32,
    pub observed_requests: u32,
    pub limitations: Vec<String>,
    pub fields: Vec<SessionCensusField>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct SessionCensusClientGroups {
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub grouped_sessions: u32,
    pub ungrouped_sessions: u32,
    pub available_groups: u32,
    pub entries_limited: bool,
    pub entries: Vec<SessionCensusClientGroup>,
}

/// Native scope for a grouping label, not a database incarnation or attribution of accumulated work.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum SessionClientDatabase {
    CurrentSession { native_id: String, name: Option<String> },
    Backend { native_id: String, name: Option<String> },
    CurrentDefault { name: String },
}
impl SessionClientDatabase {
    pub fn native_id(&self) -> Option<&str> {
        match self {
            Self::CurrentSession { native_id, .. } | Self::Backend { native_id, .. } => Some(native_id),
            Self::CurrentDefault { .. } => None,
        }
    }
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::CurrentSession { name, .. } | Self::Backend { name, .. } => name.as_deref(),
            Self::CurrentDefault { name } => Some(name),
        }
    }
}

/// Coverage of the original census, not a claim of one hour of observed query work or a healthy service.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum RecentClientPopulationCoverage {
    CompleteOriginalCensus,
    PartialOriginalCensus,
    OriginalPopulationSubset,
    UnverifiedOriginalCensus,
    NativeRecencyUnavailable,
}

/// A named filter of this same original census. Selected sessions keep their lifetime totals and native clocks.
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct SessionCensusRecentClients {
    pub window_ms: u32,
    pub reported_label_policy: String,
    /// Effective completeness of this derived population, independent of the recorded native census coverage.
    pub source: SourceOutcome,
    pub coverage: RecentClientPopulationCoverage,
    pub observed_sessions: u32,
    pub excluded_sessions: u32,
    pub outside_window_sessions: u32,
    pub unknown_sessions: u32,
    /// grouped_sessions plus excluded/outside/unknown equals observed_sessions. Entries can be presentation-limited.
    pub groups: SessionCensusClientGroups,
}

#[cfg(test)]
mod tests {
    use super::SessionCensusField;

    #[test]
    fn census_totals_distinguish_zero_from_missing_inexact_and_invalid_observations() {
        let total =
            |values: &[Option<&str>]| SessionCensusField::total("reads", String::new(), values.iter().copied()).value;
        assert_eq!(total(&[]), None);
        assert_eq!(total(&[Some("0")]).as_deref(), Some("0"));
        let max = u64::MAX.to_string();
        assert_eq!(total(&[Some(&max), Some("1")]), Some((u128::from(u64::MAX) + 1).to_string()));
        assert_eq!(total(&[Some("1"), None]), None);
        assert_eq!(total(&[Some("-1"), Some("1")]), None);
        assert_eq!(total(&[Some(&u128::MAX.to_string()), Some("1")]), None);
    }
}
