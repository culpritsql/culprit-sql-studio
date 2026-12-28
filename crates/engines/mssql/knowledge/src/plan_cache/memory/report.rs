//! Explanations reference original whole-entry observations without charging their bytes to each statement.
use std::collections::BTreeSet;

use culprit_model::{
    Error, Metric, ObservationBounds, Result, SourceOutcome, SourceState, coverage::consistent_source, format, key,
    locate_error, t, time::canonical_time,
};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

use super::{CacheEntryStatement, MAX_CACHE_ENTRY_STATEMENTS, MssqlCacheEntryMemory};

mod comparison;
mod set_options;

pub use culprit_mssql_portable::reports::cache_memory::{
    CacheEntryContextDifference, CacheEntryMemoryExplanation, CacheEntryMemoryReport, CacheEntryPopulationComparison,
    CacheEntryRetainedChange,
};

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
    Ok(render_population(context, &entries, source))
}

/// A population keeps the exact native scope, separate from the completeness
/// of the archive read. Both views use the same validated, ordered entries.
pub struct CacheEntryPopulation<'a> {
    context: NativeReadContext,
    entries: Vec<Entry<'a>>,
    source: Option<SourceOutcome>,
    read_complete: bool,
}

impl<'a> CacheEntryPopulation<'a> {
    pub fn observed(
        context: NativeReadContext,
        rows: &[CacheEntryMemoryRow<'a>],
        source: Option<SourceOutcome>,
        read_complete: bool,
    ) -> Result<Self> {
        let entries = validate(&context, rows, source.as_ref())?;
        Ok(Self { context, entries, source, read_complete })
    }

    pub fn captured(
        mut context: NativeReadContext,
        focus: &super::CacheEntryMemoryFocus,
        rows: &[CacheEntryMemoryRow<'a>],
        source: SourceOutcome,
        read_complete: bool,
    ) -> Result<Self> {
        if !focus.is_valid()
            || !focus.matches_capture(&context.target, &context.partition, &context.observed_from)
            || rows.iter().any(|row| !focus.matches_entry(row.entry))
        {
            return Err(locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error()));
        }
        // A writable executor cannot prove the role of an earlier statement selection.
        context.database_writable = focus.context.database_writable;
        Self::observed(context, rows, Some(source), read_complete)
    }

    pub fn from_source<Source: crate::facts::snapshot::OwnSource + 'a>(
        source: &Source,
        observations: &[&'a Source::Row],
        outcome: SourceOutcome,
        read_complete: bool,
    ) -> Result<Self> {
        use crate::facts::{MssqlFact, snapshot::SnapshotSample as _};
        let scope: Option<&crate::facts::snapshot::FactIn<Source::Row>> =
            source.operational_header().and_then(|_| source.lend());
        let Some(MssqlFact::CacheEntryMemoryScope { focus }) = scope else {
            return Err(locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error()));
        };
        let context = source.operational_context()?;
        validate_header(&context, observations.len())?;
        let rows = observations
            .iter()
            .map(|&observation| {
                let Some(MssqlFact::MssqlCacheEntryMemory(entry)) = observation.native_fact() else {
                    return Err(locate_error!(invalid()));
                };
                if !observation.is_valid() {
                    return Err(locate_error!(invalid()));
                }
                let sample = observation.sample_identity();
                Ok(CacheEntryMemoryRow { source: sample.source.as_str(), key: sample.key, entry: entry.as_ref() })
            })
            .collect::<Result<Vec<_>>>()?;
        Self::captured(context, focus, &rows, outcome, read_complete)
    }

    pub fn explain(&self, baseline: Option<&Self>) -> Result<CacheEntryMemoryReport> {
        let report = render_population(&self.context, &self.entries, self.source.as_ref());
        match baseline {
            Some(previous) => comparison::compare(previous, self, report),
            None => Ok(report),
        }
    }
}

fn render_population(
    context: &NativeReadContext,
    entries: &[Entry<'_>],
    source: Option<&SourceOutcome>,
) -> CacheEntryMemoryReport {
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
    CacheEntryMemoryReport {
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
        context_differences: if context.has_qualified_local_owner() { differences(entries) } else { vec![] },
        entries: (1..).zip(entries).map(|(number, (key, entry))| render(number, key, entry)).collect(),
        comparison: None,
    }
}

type Entry<'a> = (&'a str, &'a MssqlCacheEntryMemory);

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

fn validate<'a>(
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
            || !handles.insert(row.entry.plan_handle.canonical())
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

/// `number` is its place in the list. Its handle can tell somebody a value of the text.
fn render(number: usize, observation_key: &str, entry: &MssqlCacheEntryMemory) -> CacheEntryMemoryExplanation {
    let (summary, investigation) = entry_words(entry);
    CacheEntryMemoryExplanation {
        observation_key: observation_key.to_owned(),
        title: t!("view.cache_entry_memory.entry.title", number = format::digits(number.to_string())),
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
            Metric::said_text(key!("view.cache_entry_memory.metric.bytes"), format::digits(entry.size_bytes.into())),
            Metric::said_text(
                key!("view.cache_entry_memory.metric.lookups"),
                format::digits(entry.lookup_count.into()),
            ),
            Metric::said_text(
                key!("view.cache_entry_memory.metric.references"),
                format::digits(entry.reference_count.into()),
            ),
        ],
        investigation,
        verify: t!("view.cache_entry_memory.verify"),
    }
}

fn entry_words(entry: &MssqlCacheEntryMemory) -> (String, String) {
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

fn known_keys(entry: &MssqlCacheEntryMemory) -> bool {
    !entry.cache_keys.is_empty()
        && entry.cache_keys.iter().all(|attribute| attribute.native_type.is_some() && attribute.value.is_some())
}

fn same_cache_keys_except(left: &MssqlCacheEntryMemory, right: &MssqlCacheEntryMemory, excluded: Option<&str>) -> bool {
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
    for (number, (left_key, left)) in (1..).zip(entries) {
        for (later, (right_key, right)) in (number + 1..).zip(&entries[number..]) {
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
                |difference| difference.render([number, later]),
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

fn same_native_statement(left: &MssqlCacheEntryMemory, right: &MssqlCacheEntryMemory) -> bool {
    left.sql_handle.is_same(&right.sql_handle)
        && left.statements.iter().any(|left| right.statements.iter().any(|right| same_native_range(left, right)))
}

fn same_native_range(left: &CacheEntryStatement, right: &CacheEntryStatement) -> bool {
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
    use culprit_model::Counter;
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
            size_bytes: Counter::new(8192),
            cache_object_type: "Compiled Plan".into(),
            object_type: "Adhoc".into(),
            lookup_count: Counter::new(2),
            reference_count: Counter::new(1),
            cache_keys: vec![CacheKeyAttribute {
                name: "set_options".into(),
                native_type: Some("int".into()),
                value: Some(set_options.into()),
            }],
            statements: vec![CacheEntryStatement {
                context: CachedStatementContext {
                    database_id: 5,
                    identity: CachedStatementIdentity {
                        twin: 0,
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
                    source_text_bytes: Some(Counter::new(14)),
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
