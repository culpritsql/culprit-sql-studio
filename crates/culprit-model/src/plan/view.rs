//! Derived plan data for renderers. Collection facts remain on Plan/PlanNode; this view is recomputed by analysis.
use super::{ActualSummary, Guess, PlanKind};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Built-in plan-view focus classification. These IDs describe which findings may use a plan's working step;
/// they are presentation facts, not an executable check registry or evidence of a cause.
pub const PLAN_FOCUS_CHECKS: &[&str] = &[
    "heavy-query",
    "regression",
    "plan-regression",
    "parameter-sensitive",
    "plan-warnings",
    "memory-grant",
    "missing-index",
    "filtered-scan",
    "scan-heavy",
    "missing-histogram",
    "tuning-advice",
];

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PlanView {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub current_type_schema: Option<PlanCurrentTypeSchemaView>,
    pub kind: PlanKind,
    pub query: Option<PlanMeasurementRef>,
    pub focus_checks: Vec<String>,
    pub cost_basis: f64,
    pub weighed: bool,
    pub states_shares: bool,
    pub real_work: bool,
    pub hottest_cost: Option<u32>,
    pub hottest_time: Option<u32>,
    pub timed_total_ms: Option<f64>,
    pub cost_note: Option<String>,
    pub time_note: Option<String>,
    pub actual: Option<ActualSummary>,
    pub nodes: Vec<PlanOperatorView>,
    pub insights: Vec<PlanInsightShare>,
}

/// Words for the separately timed catalog context; the native bounded metadata stays on PlanFacts once.
#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PlanCurrentTypeSchemaView {
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PlanMeasurementRef {
    pub query_id: String,
    pub plan_id: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PlanOperatorView {
    pub id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub page_server_io: Option<Box<PlanPageServerIoView>>,
    pub runs: Option<f64>,
    pub estimated_rows: Option<f64>,
    pub estimated_rows_for_runs: Option<f64>,
    pub rows_out: Option<f64>,
    pub rows_read: Option<f64>,
    pub misestimate: Option<f64>,
    pub guess: Option<Guess>,
    pub uncosted: bool,
    pub layout_own_share: f64,
    pub layout_subtree_share: f64,
    pub cost_share: Option<f64>,
    pub subtree_cost_share: Option<f64>,
    pub own_ms: Option<f64>,
    pub time_share: Option<f64>,
    pub subtree_time_share: Option<f64>,
    pub no_share_reason: Option<String>,
    pub finding_no_share_reason: Option<String>,
}

/// One operator's native page-server counters, formatted once without a statement-wide sum or cost verdict.
#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PlanPageServerIoView {
    pub metrics: Vec<crate::Metric>,
    pub limitations: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct PlanInsightShare {
    pub rule: crate::PlanRuleId,
    pub nodes: Vec<u32>,
    pub share: Option<f64>,
}

// Saved projections are output, not evidence. Ignore their schema on input and derive a current view from Plan facts.
pub(crate) mod output {
    use super::PlanView;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(view: &Option<PlanView>, serializer: S) -> Result<S::Ok, S::Error> {
        view.serialize(serializer)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<PlanView>, D::Error> {
        let _ = serde::de::IgnoredAny::deserialize(deserializer)?;
        Ok(None)
    }
}

/// Optional metrics from one qualifying statement. Missing metrics are different from no statement context.
pub struct PlanRunContext {
    pub reads_per_execution: Option<f64>,
    pub rows_handled_per_execution: Option<f64>,
    pub times: Option<PlanRunTimes>,
    pub writes_rows: bool,
    pub read_unit: crate::ReadUnit,
}

pub struct PlanRunTimes {
    pub mean_time_ms: f64,
    pub executions: f64,
    pub total_time_ms: f64,
    pub max_time_ms: Option<f64>,
}

impl PlanRunContext {
    /// Message selectors follow the unit of the original engine's workload counter.
    pub fn read_unit_for_message(&self) -> &'static str {
        match self.read_unit {
            crate::ReadUnit::Pages => "pages",
            crate::ReadUnit::RowsExamined => "rows_examined",
            crate::ReadUnit::RowsRead => "rows_read",
        }
    }
}

/// Measurements and advice admitted by the caller for this presentation of the plan.
pub struct PlanViewContext<'a> {
    pub measurement: Option<PlanMeasurementRef>,
    pub runs: Option<&'a PlanRunContext>,
    pub insights: Option<&'a super::PlanInsights>,
}
