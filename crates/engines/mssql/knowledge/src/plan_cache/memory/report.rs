//! Explanations reference original whole-entry observations without charging their bytes to each statement.
use std::collections::BTreeSet;

use culprit_model::{
    Error, Metric, ObservationBounds, Result, SourceOutcome, SourceState, coverage::consistent_source, format, key,
    locate_error, t, time::canonical_time,
};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{CacheEntryStatement, MAX_CACHE_ENTRY_STATEMENTS, MssqlCacheEntryMemory};

mod comparison;
mod set_options;
pub use comparison::{CacheEntryMemoryInput, compare};

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CacheEntryMemoryReport {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<CacheEntryMemoryExplanation>,
    pub context_differences: Vec<CacheEntryContextDifference>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub comparison: Option<Box<CacheEntryPopulationComparison>>,
}

/// Two authenticated selected sets, never a database-wide cache census or a creation/eviction history.
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CacheEntryPopulationComparison {
    pub title: String,
    pub summary: String,
    pub entries_before: u32,
    pub entries_after: u32,
    pub bytes_before: String,
    pub bytes_after: String,
    pub limitations: Vec<String>,
    pub retained_entries: Vec<CacheEntryRetainedChange>,
    pub additional_contexts: Vec<CacheEntryContextDifference>,
}

/// Native counters belong to this exact retained entry incarnation, not to all copies of its statements.
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CacheEntryRetainedChange {
    pub baseline_observation_key: String,
    pub observation_key: String,
    pub metrics: Vec<Metric>,
    pub explanation: String,
    pub investigation: String,
    pub verify: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CacheEntryMemoryExplanation {
    pub observation_key: String,
    pub title: String,
    pub explanation: String,
    pub metrics: Vec<Metric>,
    pub investigation: String,
    pub verify: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CacheEntryContextDifference {
    pub left_observation_key: String,
    pub right_observation_key: String,
    pub attributes: Vec<String>,
    pub explanation: String,
    pub investigation: String,
}

#[derive(Clone, Copy)]
pub struct CacheEntryMemoryRow<'a> {
    pub source: &'a str,
    pub key: &'a str,
    pub entry: &'a MssqlCacheEntryMemory,
}

pub fn explain(
    context: &NativeReadContext,
    rows: &[CacheEntryMemoryRow<'_>],
    source: Option<&SourceOutcome>,
) -> Result<CacheEntryMemoryReport> {
    let entries = validate(context, rows, source)?;
    let mut limitations = vec![
        t!("view.cache_entry_memory.limit.selected"),
        t!("view.cache_entry_memory.limit.memory"),
        t!("view.cache_entry_memory.limit.lookups"),
        t!("view.cache_entry_memory.limit.continuity"),
    ];
    if !context.has_qualified_local_owner() {
        limitations.push(t!("view.cache_entry_memory.limit.owner"));
    }
    if entries.iter().any(|(_, entry)| !known_keys(entry)) {
        limitations.push(t!("view.cache_entry_memory.limit.keys"));
    }
    match source.map(|source| source.state) {
        None => limitations.push(t!("view.cache_entry_memory.limit.source_unknown")),
        Some(SourceState::Partial) => limitations.push(t!("view.cache_entry_memory.limit.source_partial")),
        Some(SourceState::Unavailable | SourceState::NotApplicable) => {
            limitations.push(t!("view.cache_entry_memory.limit.source_unavailable"))
        }
        Some(SourceState::Collected | SourceState::Empty) => {}
    }
    Ok(CacheEntryMemoryReport {
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(|source| source.reason_text().map(str::to_owned)),
        title: t!("view.cache_entry_memory.title"),
        summary: if entries.is_empty() {
            t!("view.cache_entry_memory.summary.empty")
        } else {
            t!(
                "view.cache_entry_memory.summary.entries",
                n = entries.len(),
                count = format::count(entries.len() as f64)
            )
        },
        limitations,
        context_differences: if context.has_qualified_local_owner() { differences(&entries) } else { vec![] },
        entries: entries.into_iter().map(|(key, entry)| render(key, entry)).collect(),
        comparison: None,
    })
}

pub(self) type Entry<'a> = (&'a str, &'a MssqlCacheEntryMemory);

pub fn validate_header(context: &NativeReadContext, row_count: usize) -> Result<()> {
    if !context.is_valid()
        || !matches!(context.target, CollectionTarget::Database(_))
        || context.target.engine() != crate::ID
        || !matches!(context.partition, SourcePartition::InstanceLocal { .. })
        || row_count > MAX_CACHE_ENTRY_STATEMENTS
    {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

pub(self) fn validate<'a>(
    context: &NativeReadContext,
    rows: &[CacheEntryMemoryRow<'a>],
    source: Option<&SourceOutcome>,
) -> Result<Vec<Entry<'a>>> {
    validate_header(context, rows.len())?;
    if !consistent_source(source, rows.iter().map(|row| row.source)) {
        return Err(locate_error!(invalid()));
    }
    let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until)
        .ok_or_else(|| locate_error!(invalid()))?;
    let mut keys = BTreeSet::new();
    let mut handles = BTreeSet::new();
    let mut point = None;
    let mut entries = Vec::new();
    for row in rows {
        let at = canonical_time(&row.entry.observed_at)?;
        if !bounds.contains(&row.entry.observed_at)
            || !keys.insert(row.key)
            || !handles.insert(row.entry.plan_handle.to_ascii_lowercase())
            || point.as_ref().is_some_and(|point| point != &at)
        {
            return Err(locate_error!(invalid()));
        }
        point = Some(at);
        entries.push((row.key, row.entry));
    }
    entries.sort_by(|left, right| left.0.cmp(right.0));
    Ok(entries)
}

fn render(observation_key: &str, entry: &MssqlCacheEntryMemory) -> CacheEntryMemoryExplanation {
    let (summary, investigation) = entry_words(entry);
    CacheEntryMemoryExplanation {
        observation_key: observation_key.to_owned(),
        title: t!("view.cache_entry_memory.entry.title", handle = &entry.plan_handle),
        explanation: format!(
            "{} {}",
            summary,
            t!(
                "view.cache_entry_memory.entry.statements",
                n = entry.statements.len(),
                count = format::count(entry.statements.len() as f64)
            )
        ),
        metrics: vec![
            Metric::said_text(key!("view.cache_entry_memory.metric.bytes"), format::digits(entry.size_bytes.clone())),
            Metric::said_text(
                key!("view.cache_entry_memory.metric.lookups"),
                format::digits(entry.lookup_count.clone()),
            ),
            Metric::said_text(
                key!("view.cache_entry_memory.metric.references"),
                format::digits(entry.reference_count.clone()),
            ),
        ],
        investigation,
        verify: t!("view.cache_entry_memory.verify"),
    }
}

pub(self) fn entry_words(entry: &MssqlCacheEntryMemory) -> (String, String) {
    match (entry.cache_object_type.as_str(), entry.object_type.as_str()) {
        ("Compiled Plan Stub", _) => {
            (t!("view.cache_entry_memory.entry.stub"), t!("view.cache_entry_memory.investigate.stub"))
        }
        ("Compiled Plan", "Adhoc") => {
            (t!("view.cache_entry_memory.entry.adhoc"), t!("view.cache_entry_memory.investigate.adhoc"))
        }
        ("Compiled Plan", "Prepared") => {
            (t!("view.cache_entry_memory.entry.prepared"), t!("view.cache_entry_memory.investigate.prepared"))
        }
        ("Compiled Plan", _) => {
            (t!("view.cache_entry_memory.entry.module"), t!("view.cache_entry_memory.investigate.module"))
        }
        _ => (t!("view.cache_entry_memory.entry.other"), t!("view.cache_entry_memory.investigate.other")),
    }
}

pub(self) fn known_keys(entry: &MssqlCacheEntryMemory) -> bool {
    !entry.cache_keys.is_empty()
        && entry.cache_keys.iter().all(|attribute| attribute.native_type.is_some() && attribute.value.is_some())
}

pub(self) fn same_cache_keys_except(
    left: &MssqlCacheEntryMemory,
    right: &MssqlCacheEntryMemory,
    excluded: Option<&str>,
) -> bool {
    known_keys(left)
        && known_keys(right)
        && left.cache_keys.len() == right.cache_keys.len()
        && left.cache_keys.iter().all(|left| {
            right.cache_keys.iter().find(|right| left.name == right.name).is_some_and(|right| {
                left.native_type == right.native_type
                    && (excluded == Some(left.name.as_str()) || left.value == right.value)
            })
        })
}

fn differences(entries: &[Entry<'_>]) -> Vec<CacheEntryContextDifference> {
    let mut differences = Vec::new();
    for (index, (left_key, left)) in entries.iter().enumerate() {
        for (right_key, right) in &entries[index + 1..] {
            if !known_keys(left) || !known_keys(right) || !same_native_statement(left, right) {
                continue;
            }
            let attributes = left
                .cache_keys
                .iter()
                .filter_map(|left| {
                    let right = right.cache_keys.iter().find(|right| left.name == right.name)?;
                    (left.native_type != right.native_type || left.value != right.value).then(|| left.name.clone())
                })
                .collect::<Vec<_>>();
            if attributes.is_empty() {
                continue;
            }
            let (explanation, investigation) = set_options::select(left, right).map_or_else(
                || {
                    (
                        t!("view.cache_entry_memory.context.difference", attributes = attributes.join(", ")),
                        t!("view.cache_entry_memory.context.investigation"),
                    )
                },
                |difference| difference.render(),
            );
            differences.push(CacheEntryContextDifference {
                left_observation_key: (*left_key).to_owned(),
                right_observation_key: (*right_key).to_owned(),
                explanation,
                investigation,
                attributes,
            });
        }
    }
    differences
}

pub(self) fn same_native_statement(left: &MssqlCacheEntryMemory, right: &MssqlCacheEntryMemory) -> bool {
    left.sql_handle.eq_ignore_ascii_case(&right.sql_handle)
        && left.statements.iter().any(|left| right.statements.iter().any(|right| same_native_range(left, right)))
}

pub(self) fn same_native_range(left: &CacheEntryStatement, right: &CacheEntryStatement) -> bool {
    left.context.database_id == right.context.database_id
        && left.context.identity.statement_start_bytes == right.context.identity.statement_start_bytes
        && left.context.identity.statement_end_bytes == right.context.identity.statement_end_bytes
}

pub fn invalid() -> Error {
    Error::invalid(t!("view.cache_entry_memory.invalid"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan_cache::{
        memory::CacheKeyAttribute,
        runtime::{CachedStatementContext, CachedStatementIdentity},
    };
    use culprit_model::{
        DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceId,
        plan::DefinitionPayload, workload::StatementOrigin,
    };

    fn context() -> NativeReadContext {
        let member = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("host"),
            native: NativeIdentity::new("instance"),
        };
        NativeReadContext {
            target: DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into(),
            partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("epoch-1".into()) },
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
            database_writable: Some(true),
        }
    }

    fn entry(plan_handle: &str, set_options: &str) -> MssqlCacheEntryMemory {
        MssqlCacheEntryMemory {
            observed_at: "2026-01-01T00:00:00Z".into(),
            plan_handle: plan_handle.into(),
            sql_handle: "0x0304".into(),
            size_bytes: "8192".into(),
            cache_object_type: "Compiled Plan".into(),
            object_type: "Adhoc".into(),
            lookup_count: "2".into(),
            reference_count: "1".into(),
            cache_keys: vec![CacheKeyAttribute {
                name: "set_options".into(),
                native_type: Some("int".into()),
                value: Some(set_options.into()),
            }],
            statements: vec![CacheEntryStatement {
                context: CachedStatementContext {
                    database_id: 5,
                    identity: CachedStatementIdentity {
                        plan_handle: plan_handle.into(),
                        sql_handle: "0x0304".into(),
                        statement_start_bytes: 0,
                        statement_end_bytes: 14,
                        created_without_offset: "2026-01-01T00:00:00".into(),
                        plan_generation: "1".into(),
                    },
                    query_hash: None,
                    origin: StatementOrigin::Application,
                    monitoring_template_id: None,
                    source_text_bytes: Some("14".into()),
                    source_text_complete: true,
                },
                statement: DefinitionPayload::sql_with_grammar("SELECT 1", culprit_mssql_portable::PROFILE.grammar()),
            }],
        }
    }

    #[test]
    fn identifies_boolean_set_option_difference_for_same_statement() {
        let ctx = context();
        let a = entry("0x01", "4347");
        let b = entry("0x02", "251");
        let source = SourceOutcome {
            source: SourceId::parse("cache-entry-memory").unwrap(),
            state: SourceState::Collected,
            reason: None,
        };
        let report = explain(
            &ctx,
            &[
                CacheEntryMemoryRow { source: "cache-entry-memory", key: "k1", entry: &a },
                CacheEntryMemoryRow { source: "cache-entry-memory", key: "k2", entry: &b },
            ],
            Some(&source),
        )
        .unwrap();
        assert_eq!(report.entries.len(), 2);
        assert_eq!(report.context_differences.len(), 1);
        assert_eq!(report.context_differences[0].attributes, vec!["set_options"]);
        assert!(report.context_differences[0].explanation.contains("ARITH_ABORT"));
    }
}
