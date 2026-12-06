//! Native statement-cache grant and usage counts retain their original handle and nullable measurements.
use super::runtime::CachedStatementContext;
use culprit_model::{
    Counter,
    ids::valid_evidence_key as valid_key,
    plan::DefinitionPayload,
    time::{valid_local_time, valid_reset},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

fn valid_counter(value: &str) -> bool {
    Counter::from_native_decimal(value).is_some()
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct StatementGrantStatistics {
    pub context: CachedStatementContext,
    /// Only a complete, bounded native statement is available. Missing or module-prefix-only text stays explicit.
    pub statement: DefinitionPayload,
    pub available_columns: Vec<String>,
    pub executions: Option<String>,
    pub last_execution_without_offset: Option<String>,
    pub total_grant_kibibytes: Option<String>,
    pub total_used_kibibytes: Option<String>,
    pub last_grant_kibibytes: Option<String>,
    pub last_used_kibibytes: Option<String>,
    pub min_grant_kibibytes: Option<String>,
    pub min_used_kibibytes: Option<String>,
    pub max_grant_kibibytes: Option<String>,
    pub max_used_kibibytes: Option<String>,
    pub reset: culprit_model::ResetMarker,
}
impl StatementGrantStatistics {
    pub fn is_valid(&self) -> bool {
        let mut columns = std::collections::BTreeSet::new();
        let counters = [
            &self.total_grant_kibibytes,
            &self.total_used_kibibytes,
            &self.last_grant_kibibytes,
            &self.last_used_kibibytes,
            &self.min_grant_kibibytes,
            &self.min_used_kibibytes,
            &self.max_grant_kibibytes,
            &self.max_used_kibibytes,
        ];
        self.context.is_valid()
            && self.statement.is_valid()
            && (!self.statement.is_available()
                || self.context.identity.has_plan_handle()
                    && self.context.identity.has_sql_handle()
                    && self.context.source_text_complete
                    && self
                        .context
                        .source_text_bytes
                        .as_deref()
                        .is_some_and(|bytes| bytes.parse::<u64>().is_ok_and(|bytes| bytes > 0)))
            && self.executions.as_deref().is_none_or(valid_counter)
            && self.executions.is_some() == self.context.identity.has_plan_handle()
            && self.available_columns.len() <= 128
            && self.available_columns.iter().all(|name| valid_key(name) && columns.insert(name))
            && counters.into_iter().flatten().all(|value| valid_counter(value))
            && (self.context.identity.has_plan_handle() || counters.iter().all(|value| value.is_none()))
            && self.last_execution_without_offset.as_deref().is_none_or(|v| valid_local_time(v))
            && valid_reset(&self.reset)
    }
}
