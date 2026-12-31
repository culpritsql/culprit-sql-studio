//! Native statement-cache grant and usage counts retain their original handle and nullable measurements.

use super::runtime::{
    CachedStatementContext,
    read::{valid_cache_capture, valid_cache_target},
};
use crate::read_sources::activity::STATEMENT_GRANTS;
use crate::reads::{MaskedText, ReadRow, Shared, Texts};
use culprit_model::{
    CaptureIdentity, Counter, MeasurementScope, OriginalDigest, Result, StateSourceCoverage,
    ids::valid_evidence_key as valid_key,
    plan::{DefinitionPayload, digest},
    time::{valid_local_time, valid_reset},
};
use culprit_mssql_portable::reports::statements::RowName;
use culprit_protocol::DefinitionContentKind;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub(crate) mod snapshot;
#[cfg(test)]
mod tests;

/// Independent original reads are retained separately, including source coverage and native observation bounds.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct StatementGrantSnapshot<Source> {
    /// Caller-owned read identity, distinct from native member/epoch authority. Archive reads use their capture ID.
    pub capture: CaptureIdentity,
    pub description: Source,
    pub observations: Vec<StatementGrantStatistics>,
}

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
        let source = STATEMENT_GRANTS.id.to_owned();
        let coverage = match &rows {
            // Hash-selected entries can never exhaust the entire plan cache.
            Some(rows) => {
                let count = crate::row::narrow::<u32>(rows.len())?;
                culprit_model::StateSourceCoverage::partial(
                    source,
                    count,
                    culprit_model::coverage::WhyPartial::OnlyAsked,
                )
            }
            None => culprit_model::StateSourceCoverage::not_applicable(source),
        };
        let observations = rows.unwrap_or_default();
        if !valid_cache_capture(&capture)
            || !context.is_valid()
            || !valid_cache_target(&context.target)
            || !matches!(context.partition, culprit_protocol::SourcePartition::InstanceLocal { .. })
            || !coverage.is_valid()
        {
            return Err(crate::row::invalid_data());
        }
        checked_entries(&observations, coverage.records, true)?;
        Ok(Self { capture, context, coverage, observations })
    }
}

/// One original cache read, carrying both the capture key and the namespace for comparing entries across reads.
pub(crate) struct RetainedGrantRead<'a> {
    pub(crate) capture: &'a CaptureIdentity,
    pub(crate) snapshot_key: String,
    pub(crate) scope_key: String,
    pub(crate) source_scope_id: String,
    pub(crate) qualified: bool,
    pub(crate) coverage: &'a StateSourceCoverage,
    pub(crate) observations: &'a [StatementGrantStatistics],
}

impl<'a> RetainedGrantRead<'a> {
    pub(crate) fn entries(&self, read_complete: bool) -> Result<Vec<GrantEntry<'a>>> {
        checked_entries(self.observations, self.coverage.records, read_complete)
    }
}

#[derive(Clone, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub(crate) struct GrantEntry<'a> {
    pub row: &'a StatementGrantStatistics,
    pub name: RowName,
}

impl<'a> GrantEntry<'a> {
    fn checked(row: &'a StatementGrantStatistics) -> Option<Self> {
        if !row.is_valid() {
            return None;
        }
        Some(Self { row, name: row.context.identity.row_name().ok()? })
    }

    /// Two reads of one cache have the same proof for the same entry only. The key is its name, and another entry of another
    /// read can have the same one.
    pub(crate) fn entry_proof(&self, scope_key: &str) -> Result<OriginalDigest> {
        let context = &self.row.context;
        culprit_protocol::capture_digest(&(scope_key, context.database_id, context.identity.proof()?)).map(Into::into)
    }

    pub(crate) fn entry_key(&self, scope_key: &str) -> Result<String> {
        serde_json::to_vec(&(scope_key, self.row.context.database_id, self.name.clone().into_text()))
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(culprit_protocol::CollectionStop::InvalidPage.error()))
    }
}

/// A partial archive may have fewer decoded entries than the immutable capture descriptor.
pub fn valid_entries(rows: &[StatementGrantStatistics], records: u32, read_complete: bool) -> bool {
    checked_entries(rows, records, read_complete).is_ok()
}

fn checked_entries(
    rows: &[StatementGrantStatistics],
    records: u32,
    read_complete: bool,
) -> Result<Vec<GrantEntry<'_>>> {
    if rows.len() > culprit_protocol::CollectionBudget::upper_limits().max_snapshot_rows as usize
        || rows.len() > records as usize
        || (read_complete && records as usize != rows.len())
    {
        return Err(crate::row::invalid_data());
    }
    let entries = rows.iter().map(GrantEntry::checked).collect::<Option<Vec<_>>>();
    let entries = entries.ok_or_else(crate::row::invalid_data)?;
    RowName::each_once(entries.iter().map(|entry| &entry.name))?;
    Ok(entries)
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct StatementGrantStatistics {
    pub context: CachedStatementContext,
    /// Only a complete, bounded native statement is available. Missing or module-prefix-only text stays explicit.
    pub statement: DefinitionPayload,
    pub available_columns: Vec<String>,
    pub executions: Option<Counter>,
    pub last_execution_without_offset: Option<String>,
    pub total_grant_kibibytes: Option<Counter>,
    pub total_used_kibibytes: Option<Counter>,
    pub last_grant_kibibytes: Option<Counter>,
    pub last_used_kibibytes: Option<Counter>,
    pub min_grant_kibibytes: Option<Counter>,
    pub min_used_kibibytes: Option<Counter>,
    pub max_grant_kibibytes: Option<Counter>,
    pub max_used_kibibytes: Option<Counter>,
    pub reset: culprit_model::ResetMarker,
}
impl StatementGrantStatistics {
    pub fn entry_key(&self, scope_key: &str) -> Result<String> {
        GrantEntry::checked(self)
            .ok_or_else(|| culprit_model::locate_error!(culprit_protocol::CollectionStop::InvalidPage.error()))?
            .entry_key(scope_key)
    }

    pub fn is_complete_scope(&self) -> bool {
        self.context.identity.has_plan_handle()
    }
}

impl ReadRow for StatementGrantStatistics {
    const TEXTS: Texts<Self> = Texts::Masked(&[MaskedText {
        kind: DefinitionContentKind::Sql,
        at: "statement",
        text: |grants| Some(&grants.statement),
        mask: |grants, grammar| grants.statement.redact_for_grammar(grammar),
    }]);
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        self.context.identity.row_name().map(RowName::into_text)
    }

    fn is_valid(&self) -> bool {
        let mut columns = std::collections::BTreeSet::new();
        let counters = [
            self.total_grant_kibibytes,
            self.total_used_kibibytes,
            self.last_grant_kibibytes,
            self.last_used_kibibytes,
            self.min_grant_kibibytes,
            self.min_used_kibibytes,
            self.max_grant_kibibytes,
            self.max_used_kibibytes,
        ];
        self.context.is_valid()
            && self.statement.is_valid()
            && (!self.statement.is_available()
                || self.context.identity.has_plan_handle()
                    && self.context.identity.has_sql_handle()
                    && self.context.source_text_complete
                    && self.context.source_text_bytes.is_some_and(|bytes| bytes.get() > 0))
            && self.executions.is_some() == self.context.identity.has_plan_handle()
            && self.available_columns.len() <= 128
            && self.available_columns.iter().all(|name| valid_key(name) && columns.insert(name))
            && (self.context.identity.has_plan_handle() || counters.iter().all(Option::is_none))
            && self.last_execution_without_offset.as_deref().is_none_or(valid_local_time)
            && valid_reset(&self.reset)
    }
}
