//! SQL Server Query Store tuning recommendations, forced plans, and hints.
use super::{AutomaticTuningOption, QueryStoreScope, RecommendedIndex};
use culprit_model::{
    Counter,
    ids::valid_evidence_key as valid_key,
    plan::DefinitionPayload,
    time::{canonical_time, valid_local_time, valid_reset},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

fn valid_counter(value: &str) -> bool {
    Counter::from_native_decimal(value).is_some()
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct TuningPlanStatistics {
    pub plan_id: Option<String>,
    pub executions: Option<String>,
    pub aborted: Option<String>,
    /// Recommendation-time statistics, not current runtime measurements.
    pub avg_cpu_us: Option<f64>,
    pub stdev_cpu_us: Option<f64>,
}
impl TuningPlanStatistics {
    fn is_valid(&self) -> bool {
        [&self.plan_id, &self.executions, &self.aborted].into_iter().flatten().all(|v| valid_counter(v))
            && [self.avg_cpu_us, self.stdev_cpu_us].into_iter().flatten().all(|v| v.is_finite() && v >= 0.0)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct NativeTuningRecommendation {
    /// Scope of query/plan references only. This does not establish the authority of a database-wide index recommendation.
    pub plan_scope: QueryStoreScope,
    pub name: String,
    pub kind: String,
    pub reason: Option<String>,
    pub state: Option<String>,
    pub state_reason: Option<String>,
    pub score: Option<u8>,
    pub query_id: Option<String>,
    pub regressed: TuningPlanStatistics,
    pub recommended: TuningPlanStatistics,
    pub script: DefinitionPayload,
    pub index: Option<RecommendedIndex>,
    /// Native datetime2 values have no time-zone offset. Preserve them separately from the app's UTC estimate.
    pub valid_since_without_offset: Option<String>,
    pub last_refresh_without_offset: Option<String>,
    pub applied_without_offset: Option<String>,
    pub valid_since_utc_estimate: Option<String>,
    pub applied_utc_estimate: Option<String>,
    /// Query Store exposes this as datetimeoffset, so it is an established UTC instant.
    pub last_execution_at: Option<String>,
    pub is_executable: Option<bool>,
    pub is_revertable: Option<bool>,
}

impl NativeTuningRecommendation {
    /// Only recommendation-time native means are compared. This is not measured elapsed work saved or a prediction.
    pub fn estimated_cpu_reduction(&self) -> Option<f64> {
        let (bad, good) = (self.regressed.avg_cpu_us?, self.recommended.avg_cpu_us?);
        (bad.is_finite() && bad > 0.0 && good.is_finite() && good >= 0.0).then(|| ((bad - good) / bad).clamp(0.0, 1.0))
    }

    /// Compare original exact counts, before any display conversion can collapse adjacent values above 2^53.
    pub fn regressed_has_more_aborted_executions(&self) -> bool {
        self.regressed
            .aborted
            .as_deref()
            .and_then(|value| value.parse::<u64>().ok())
            .zip(self.recommended.aborted.as_deref().and_then(|value| value.parse::<u64>().ok()))
            .is_some_and(|(bad, good)| bad > good)
    }

    pub fn redact_for_grammar(&mut self, grammar: &culprit_model::GrammarProfile) {
        redact_payload(&mut self.script, grammar);
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct NativeForcedPlan {
    pub plan_scope: QueryStoreScope,
    pub query_id: String,
    pub plan_id: String,
    pub failures: String,
    pub last_failure_reason: Option<String>,
    pub last_execution_at: Option<String>,
    pub forcing: Option<String>,
    pub reset: culprit_model::ResetMarker,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct NativeQueryHint {
    pub hint_id: String,
    pub query_id: String,
    pub scope: QueryStoreScope,
    pub hint: DefinitionPayload,
    pub failures: String,
    pub last_failure_reason: Option<String>,
    pub native_source: Option<i32>,
    pub native_source_name: Option<String>,
    pub reset: culprit_model::ResetMarker,
}

impl NativeQueryHint {
    pub fn redact_for_grammar(&mut self, grammar: &culprit_model::GrammarProfile) {
        redact_payload(&mut self.hint, grammar);
    }
}

fn redact_payload(payload: &mut DefinitionPayload, grammar: &culprit_model::GrammarProfile) {
    if let DefinitionPayload::Available { text, .. } = payload {
        *payload = DefinitionPayload::sql_with_grammar(text, grammar);
    }
}

pub fn tuning_scoped_key(key: &str, scope: &QueryStoreScope) -> String {
    match scope {
        QueryStoreScope::Local => format!("{key}:local"),
        QueryStoreScope::ReplicaGroup { id } => format!("{key}:replica:{id}"),
        QueryStoreScope::Unknown => format!("{key}:unknown"),
    }
}

fn optional_tuning_text(value: &Option<String>) -> bool {
    value.as_ref().is_none_or(|v| v.len() <= 16 * 1024)
}

fn tuning_instant(value: &Option<String>) -> bool {
    value.as_deref().is_none_or(|v| v.len() <= 64 && canonical_time(v).is_ok())
}

fn tuning_local(value: &Option<String>) -> bool {
    value.as_deref().is_none_or(valid_local_time)
}

pub fn valid_tuning_option(v: &AutomaticTuningOption) -> bool {
    [&v.name, &v.desired, &v.actual].into_iter().all(|v| valid_key(v)) && optional_tuning_text(&v.reason)
}

pub fn valid_tuning_recommendation(v: &NativeTuningRecommendation) -> bool {
    v.plan_scope.is_valid()
        && [&v.name, &v.kind].into_iter().all(|v| !v.is_empty() && v.len() <= 16 * 1024)
        && [&v.reason, &v.state, &v.state_reason].into_iter().all(optional_tuning_text)
        && v.score.is_none_or(|v| v <= 100)
        && v.query_id.as_deref().is_none_or(valid_counter)
        && v.regressed.is_valid()
        && v.recommended.is_valid()
        && v.script.is_valid()
        && [&v.valid_since_without_offset, &v.last_refresh_without_offset, &v.applied_without_offset]
            .into_iter()
            .all(tuning_local)
        && [&v.valid_since_utc_estimate, &v.applied_utc_estimate, &v.last_execution_at].into_iter().all(tuning_instant)
        && v.index.as_ref().is_none_or(|i| {
            [&i.schema, &i.table].into_iter().all(|v| !v.is_empty() && v.len() <= 2048)
                && optional_tuning_text(&i.name)
                && i.columns.len() <= 1024
                && i.include.len() <= 1024
                && i.columns.iter().chain(&i.include).all(|v| !v.is_empty() && v.len() <= 2048)
        })
}

pub fn valid_tuning_forced_plan(v: &NativeForcedPlan) -> bool {
    v.plan_scope.is_valid()
        && [&v.query_id, &v.plan_id, &v.failures].into_iter().all(|v| valid_counter(v))
        && optional_tuning_text(&v.last_failure_reason)
        && optional_tuning_text(&v.forcing)
        && tuning_instant(&v.last_execution_at)
        && valid_reset(&v.reset)
}

pub fn valid_tuning_query_hint(v: &NativeQueryHint) -> bool {
    [&v.hint_id, &v.query_id, &v.failures].into_iter().all(|v| valid_counter(v))
        && v.scope.is_valid()
        && v.hint.is_valid()
        && optional_tuning_text(&v.last_failure_reason)
        && optional_tuning_text(&v.native_source_name)
        && valid_reset(&v.reset)
}
