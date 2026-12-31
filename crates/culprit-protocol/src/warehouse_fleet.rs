//! Source-free triage of authenticated archive publications.
use crate::{
    CollectedEvidenceMetrics, DamagedRows, PublishedResourceSelector, PublishedResourceWindow,
    derived_diagnosis::DerivedLeftOut, published_resources::field,
};
use culprit_model::{EngineId, Result, SharedResourceKind, derived_diagnosis::DerivedOutputCoverageSet, valid_digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MAX_WAREHOUSE_FLEET_PAGE_ROWS: u32 = 24;
pub const DEFAULT_WAREHOUSE_FLEET_MAX_AGE_SECONDS: u32 = 1800;
pub const MAX_WAREHOUSE_FLEET_AGE_SECONDS: u32 = 7 * 86_400;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseFleetFilter {
    pub environment: Option<String>,
    #[engine_owners(ignore = "a fleet request filter selects rows and does not own evidence")]
    pub engine: Option<EngineId>,
    pub attention_only: bool,
    pub shared_group: Option<String>,
}

impl WarehouseFleetFilter {
    pub fn is_valid(&self) -> bool {
        self.environment.as_deref().is_none_or(valid_filter_label)
            && self.shared_group.as_deref().is_none_or(valid_filter_label)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WarehouseFleetSort {
    #[default]
    Attention,
    Resource,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseFleetCursor {
    /// Consistency binding to the exact contract, recovery namespace and fleet request parameters.
    pub selection_key: String,
    pub resource_id: String,
}

impl WarehouseFleetCursor {
    pub fn is_valid(&self) -> bool {
        valid_digest(&self.selection_key) && valid_digest(&self.resource_id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseFleetRequest {
    pub as_of: String,
    pub window: Option<PublishedResourceWindow>,
    pub max_age_seconds: u32,
    pub filter: WarehouseFleetFilter,
    pub sort: WarehouseFleetSort,
    pub page_rows: u32,
    pub after: Option<WarehouseFleetCursor>,
}

impl Default for WarehouseFleetRequest {
    fn default() -> Self {
        Self {
            as_of: chrono::Utc::now().to_rfc3339(),
            window: None,
            max_age_seconds: DEFAULT_WAREHOUSE_FLEET_MAX_AGE_SECONDS,
            filter: WarehouseFleetFilter::default(),
            sort: WarehouseFleetSort::default(),
            page_rows: MAX_WAREHOUSE_FLEET_PAGE_ROWS,
            after: None,
        }
    }
}

impl WarehouseFleetRequest {
    pub fn validate(&self) -> Result<()> {
        field("as_of", utc(&self.as_of).is_some())?;
        field("window", self.window.as_ref().is_none_or(PublishedResourceWindow::is_valid))?;
        field("max_age_seconds", (1..=MAX_WAREHOUSE_FLEET_AGE_SECONDS).contains(&self.max_age_seconds))?;
        field("filter", self.filter.is_valid())?;
        field("page_rows", (1..=MAX_WAREHOUSE_FLEET_PAGE_ROWS).contains(&self.page_rows))?;
        field("after", self.after.as_ref().is_none_or(WarehouseFleetCursor::is_valid))
    }

    pub fn accepts_acquisition(&self, from: &str, until: &str) -> bool {
        let (Some(from), Some(until), Some(as_of)) = (utc(from), utc(until), utc(&self.as_of)) else {
            return false;
        };
        from <= until
            && until <= as_of
            && self.window.as_ref().is_none_or(|window| {
                utc(&window.from).zip(utc(&window.until)).is_some_and(|(start, end)| from < end && until >= start)
            })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WarehouseFleetFreshness {
    Observed,
    Stale,
    Partial,
    NoDerivedDiagnosis,
    ClockBoundary,
    UnknownClock,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseFleetSharedGroup {
    pub member_id: String,
    pub member_kind: SharedResourceKind,
    pub label: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseFleetRowTelemetry {
    pub cpu_pct: Option<f64>,
    pub memory_pct: Option<f64>,
    pub data_io_pct: Option<f64>,
    pub workers_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub load_sparkline: Vec<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cpu_sparkline: Vec<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dominant_wait: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseCollectorTarget {
    pub connection_id: String,
    pub connection_name: String,
    pub engine: EngineId,
    pub connection_outcome: CollectorConnectionOutcome,
    pub original_status: Option<String>,
    pub original_stop: Option<String>,
    pub started_at: String,
    pub finished_at: String,
    pub elapsed_ms: Option<f64>,
    pub source_queries: Option<u32>,
}

/// Inputs assembled by replay before applying fleet attention policy.
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseFleetRowFacts {
    pub resource_id: String,
    pub selector: PublishedResourceSelector,
    pub engine: EngineId,
    pub database_name: String,
    pub connection_alias: Option<String>,
    pub environment: Option<String>,
    pub shared_group: Option<WarehouseFleetSharedGroup>,
    pub freshness: WarehouseFleetFreshness,
    pub latest_collected_from: String,
    pub latest_collected_until: String,
    pub latest_observed_from: Option<String>,
    pub latest_observed_until: Option<String>,
    pub active_incidents: u32,
    pub uncertain_incidents: u32,
    pub high_findings: u32,
    pub actionable_findings: u32,
    pub recent_regressions: u32,
    pub recent_changes: u32,
    pub input_read_complete: bool,
    /// What the selected diagnosis evaluated. A zero also requires a complete read. Raw captures have no diagnosis.
    pub output_coverage: Option<DerivedOutputCoverageSet>,
    /// Omitted output is independent of whether the analysis ran and its inputs were complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub left_out: Option<DerivedLeftOut>,
    pub limitations: Vec<String>,
    /// The open incidents of the server on which the database runs, in one sentence. The database itself has none about
    /// them, so the counts above don't include them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub at_the_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub telemetry: Option<WarehouseFleetRowTelemetry>,
}

impl WarehouseFleetRowFacts {
    pub fn into_row(self) -> WarehouseFleetRow {
        let needs_attention = self.active_incidents > 0
            || self.uncertain_incidents > 0
            || self.at_the_server.is_some()
            || self.high_findings > 0
            || self.recent_regressions > 0
            || !matches!(self.freshness, WarehouseFleetFreshness::Observed);
        WarehouseFleetRow { facts: self, needs_attention }
    }
}

/// Keep the facts immutable so sorting, summaries and every client see the same decision.
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseFleetRow {
    #[serde(flatten)]
    #[ts(flatten)]
    facts: WarehouseFleetRowFacts,
    needs_attention: bool,
}

impl WarehouseFleetRow {
    pub fn needs_attention(&self) -> bool {
        self.needs_attention
    }
}

impl std::ops::Deref for WarehouseFleetRow {
    type Target = WarehouseFleetRowFacts;

    fn deref(&self) -> &Self::Target {
        &self.facts
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseFleetSummary {
    pub evaluated_resources: u32,
    pub attention_resources: u32,
    pub active_incidents: u32,
    pub high_finding_resources: u32,
    pub regression_resources: u32,
    pub stale_or_partial_resources: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WarehouseFleetGap {
    OriginalUnavailable,
    NotPublished,
    AcquisitionClockBoundary,
    IncompleteDerivedAnalysis,
    /// These databases or their servers can have an open incident that the list doesn't show.
    OpenIncidentsNotRead,
    MoreCandidates,
    /// The answer leaves out so many damaged rows of the archive.
    DamagedRows {
        damaged: DamagedRows,
    },
}

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct WarehouseFleetReport {
    pub request: WarehouseFleetRequest,
    pub summary: WarehouseFleetSummary,
    pub rows: Vec<WarehouseFleetRow>,
    pub next: Option<WarehouseFleetCursor>,
    pub discovery_complete: bool,
    pub gaps: Vec<WarehouseFleetGap>,
    pub candidate_rows: u32,
    pub archive_work: CollectedEvidenceMetrics,
    pub qualifications: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub collector_targets: Option<Vec<WarehouseCollectorTarget>>,
}

fn valid_filter_label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

fn utc(value: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    culprit_model::parse_zero_offset(value).ok()
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum CollectorConnectionOutcome {
    Success,
    Failure,
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IncidentDatabaseSelector;
    use culprit_model::{derived_diagnosis::DerivedOutputCoverage::Evaluated, identity::DatabaseIdentity};

    #[test]
    fn fleet_request_validates_bounds_digests_and_filter_labels() {
        let mut request = WarehouseFleetRequest { as_of: "2026-04-01T12:00:00Z".into(), ..Default::default() };
        assert!(request.validate().is_ok());

        request.page_rows = 0;
        assert!(request.validate().is_err());
        request.page_rows = MAX_WAREHOUSE_FLEET_PAGE_ROWS + 1;
        assert!(request.validate().is_err());
        request.page_rows = MAX_WAREHOUSE_FLEET_PAGE_ROWS;

        request.max_age_seconds = 0;
        assert!(request.validate().is_err());
        request.max_age_seconds = DEFAULT_WAREHOUSE_FLEET_MAX_AGE_SECONDS;

        request.filter.environment = Some("prod\n".into());
        assert!(request.validate().is_err());
        request.filter.environment = Some("production".into());
        assert!(request.validate().is_ok());

        request.after = Some(WarehouseFleetCursor { selection_key: "bad".into(), resource_id: "b".repeat(64) });
        assert!(request.validate().is_err());
        request.after = Some(WarehouseFleetCursor { selection_key: "a".repeat(64), resource_id: "b".repeat(64) });
        assert!(request.validate().is_ok());
    }

    #[test]
    fn fleet_row_attention_tracks_incidents_high_findings_regressions_and_freshness() {
        let engine = EngineId::from_static("mssql");
        let database = IncidentDatabaseSelector::from_route(&DatabaseIdentity::server(
            engine.clone(),
            "orders",
            "sql.example.internal",
            1433,
            Some("inc-1".to_string()),
        ))
        .unwrap();
        let facts = WarehouseFleetRowFacts {
            resource_id: "a".repeat(64),
            selector: PublishedResourceSelector { namespace_id: "b".repeat(64), database },
            engine,
            database_name: "orders".into(),
            connection_alias: Some("orders-prod".into()),
            environment: Some("production".into()),
            shared_group: None,
            freshness: WarehouseFleetFreshness::Observed,
            latest_collected_from: "2026-04-01T11:55:00Z".into(),
            latest_collected_until: "2026-04-01T11:56:00Z".into(),
            latest_observed_from: Some("2026-04-01T11:50:00Z".into()),
            latest_observed_until: Some("2026-04-01T11:55:00Z".into()),
            active_incidents: 0,
            uncertain_incidents: 0,
            high_findings: 0,
            actionable_findings: 2,
            recent_regressions: 0,
            recent_changes: 1,
            input_read_complete: true,
            output_coverage: Some(DerivedOutputCoverageSet {
                incidents: Evaluated,
                findings: Evaluated,
                changes: Evaluated,
            }),
            left_out: None,
            limitations: vec![],
            at_the_server: None,
            telemetry: None,
        };
        let ordinary = facts.clone().into_row();
        assert!(!ordinary.needs_attention());
        let encoded = serde_json::to_value(&ordinary).unwrap();
        assert_eq!(encoded["needs_attention"], false);
        assert_eq!(encoded["recent_changes"], 1);
        assert_eq!(encoded["output_coverage"]["incidents"]["state"], "evaluated");
        assert!(encoded.get("left_out").is_none());
        assert!(encoded.get("facts").is_none());
        for observed in [
            WarehouseFleetRowFacts { active_incidents: 1, ..facts.clone() },
            WarehouseFleetRowFacts { uncertain_incidents: 1, ..facts.clone() },
            WarehouseFleetRowFacts { at_the_server: Some("Its server has one".into()), ..facts.clone() },
            WarehouseFleetRowFacts { high_findings: 1, ..facts.clone() },
            WarehouseFleetRowFacts { recent_regressions: 1, ..facts.clone() },
            WarehouseFleetRowFacts { freshness: WarehouseFleetFreshness::Stale, ..facts },
        ] {
            let row = observed.into_row();
            assert!(row.needs_attention());
            assert_eq!(serde_json::to_value(&row).unwrap()["needs_attention"], row.needs_attention());
        }
    }
}
