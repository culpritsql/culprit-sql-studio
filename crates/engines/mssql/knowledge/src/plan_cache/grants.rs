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

/// A hash-selected statement-cache read retains its own capture identity, original authority and coverage.
#[derive(Debug)]
pub struct StatementGrantRead {
    pub capture: culprit_model::CaptureIdentity,
    pub context: culprit_protocol::NativeReadContext,
    pub coverage: culprit_model::StateSourceCoverage,
    pub observations: Vec<StatementGrantStatistics>,
}
impl StatementGrantRead {
    pub fn from_selected(
        capture: culprit_model::CaptureIdentity,
        context: culprit_protocol::NativeReadContext,
        rows: Option<Vec<StatementGrantStatistics>>,
    ) -> culprit_model::Result<Self> {
        let source = crate::read_sources::activity::STATEMENT_GRANTS.id.to_owned();
        let coverage = match &rows {
            // Hash-selected entries can never exhaust the entire plan cache.
            Some(rows) => culprit_model::StateSourceCoverage::observed(
                source,
                u32::try_from(rows.len()).map_err(|_| crate::row::invalid_data())?,
                false,
            ),
            None => culprit_model::StateSourceCoverage::not_applicable(source),
        };
        let observations = rows.unwrap_or_default();
        if !valid_key(&capture.observation_id)
            || !context.is_valid()
            || !matches!(context.partition, culprit_protocol::SourcePartition::InstanceLocal { .. })
            || !coverage.is_valid()
            || !valid_entries(&observations, coverage.records, true)
        {
            return Err(crate::row::invalid_data());
        }
        Ok(Self { capture, context, coverage, observations })
    }
}
/// A partial archive may have fewer decoded entries than the immutable capture descriptor.
pub fn valid_entries(rows: &[StatementGrantStatistics], records: u32, read_complete: bool) -> bool {
    let mut identities = std::collections::BTreeSet::new();
    rows.len() <= culprit_protocol::CollectionBudget::upper_limits().max_snapshot_rows as usize
        && rows.len() <= records as usize
        && (!read_complete || records as usize == rows.len())
        && rows.iter().all(|row| row.is_valid() && row.context.identity.key().is_ok_and(|key| identities.insert(key)))
}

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
    pub fn is_complete_scope(&self) -> bool {
        self.context.identity.has_plan_handle()
    }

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
            && self.last_execution_without_offset.as_deref().is_none_or(valid_local_time)
            && valid_reset(&self.reset)
    }
}
