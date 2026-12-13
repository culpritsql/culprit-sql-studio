use crate::{ChangeEvent, SnapshotDraft as Snapshot};
use culprit_check_kit::index_definition::IndexDefinitionMatch;
use culprit_checks::views::history_diff::{HistoryDiffInput, HistoryIndex, HistorySnapshot, HistoryTable};
use culprit_model::Capability;

pub fn same_database(p: &Snapshot, c: &Snapshot) -> bool {
    p.same_database(c)
}

pub fn diff_in(
    previous: Option<&Snapshot>,
    current: &Snapshot,
    recorded: Vec<ChangeEvent>,
    engine: culprit_model::engine_access::EngineAccess,
) -> Vec<ChangeEvent> {
    diff_with_policies(previous, current, recorded, engine, crate::engines::builtin_analysis_policies())
}

pub fn diff_with_policies(
    previous: Option<&Snapshot>,
    current: &Snapshot,
    mut recorded: Vec<ChangeEvent>,
    engine: culprit_model::engine_access::EngineAccess,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
) -> Vec<ChangeEvent> {
    for event in &mut recorded {
        event.refresh_language();
    }
    // This existing pure jobs owner requires compatible original database scope and emits only native UTC records.
    // Native-local/unidentified records remain in JobsReport and never acquire a fabricated timeline instant.
    if let Ok(events) = crate::analysis::jobs::execution_events_snapshot(current) {
        recorded.extend(events);
    }

    let prev_tables = previous.map(build_tables);
    let prev_indexes = previous.map(build_indexes);
    let prev_snap = previous
        .map(|p| build_snapshot(p, prev_tables.as_deref().unwrap_or(&[]), prev_indexes.as_deref().unwrap_or(&[])));
    let curr_tables = build_tables(current);
    let curr_indexes = build_indexes(current);
    let curr_snap = build_snapshot(current, &curr_tables, &curr_indexes);

    let non_config_settings = policies.non_config_settings_for(engine.resolved());
    let foreign_key_sources =
        &[culprit_model::coverage::sources::FOREIGN_KEYS, culprit_model::coverage::sources::CATALOG];
    let constraint_sources = &[crate::source_id::CONSTRAINTS, culprit_model::coverage::sources::CATALOG];
    let compare_sharding =
        |pi: usize, ci: usize| match (previous.and_then(|p| p.indexes.get(pi)), current.indexes.get(ci)) {
            (Some(a), Some(b)) if a.key_layout().same(b.key_layout()) => IndexDefinitionMatch::Same,
            (Some(a), Some(b)) if a.docdb.is_none() || b.docdb.is_none() => IndexDefinitionMatch::Unknown,
            (Some(_), Some(_)) => IndexDefinitionMatch::Different,
            _ => IndexDefinitionMatch::Unknown,
        };

    culprit_checks::views::history_diff::diff(
        HistoryDiffInput {
            previous: prev_snap.as_ref(),
            current: &curr_snap,
            same_database: previous.is_some_and(|p| same_database(p, current)),
            profile: engine.profile(),
            grammar: engine.grammar(),
            non_config_settings,
            foreign_key_sources,
            constraint_sources,
            compare_sharding: &compare_sharding,
        },
        recorded,
        current.workload.as_ref(),
    )
}

fn build_tables(s: &Snapshot) -> Vec<HistoryTable<'_>> {
    s.tables
        .iter()
        .map(|t| HistoryTable {
            schema: &t.schema,
            name: &t.name,
            seq_scans: t.seq_scans,
            index_scans: t.index_scans,
            inserts: t.inserts,
            updates: t.updates,
            deletes: t.deletes,
            last_analyze: t.last_analyze.as_deref(),
            triggers: t.storage.as_ref().map(|st| st.parsed_options().triggers().collect()).unwrap_or_default(),
        })
        .collect()
}

fn build_indexes(s: &Snapshot) -> Vec<HistoryIndex<'_>> {
    s.indexes
        .iter()
        .map(|i| HistoryIndex {
            schema: &i.schema,
            table: &i.table,
            name: &i.name,
            kind: &i.kind,
            columns: &i.columns,
            opclasses: i.opclasses.as_deref(),
            include: &i.include,
            filter: i.filter.as_deref(),
            has_filter_facts: i.filter_facts.is_some(),
            is_unique: i.is_unique,
            is_primary_key: i.is_primary_key,
            is_disabled: i.is_disabled,
            definition: i.definition.as_deref(),
            reads: i.reads,
            writes: i.writes,
            seeks: i.seeks,
            scans: i.scans,
            lookups: i.lookups,
        })
        .collect()
}

fn build_snapshot<'a>(
    s: &'a Snapshot,
    tables: &'a [HistoryTable<'a>],
    indexes: &'a [HistoryIndex<'a>],
) -> HistorySnapshot<'a> {
    HistorySnapshot {
        taken_at: &s.taken_at,
        product: &s.server.product,
        version: &s.server.version,
        started_at: s.server.started_at.as_deref(),
        has_index_usage: s.server.has(Capability::IndexUsage),
        uptime_hours: s.pressure.as_ref().and_then(|p| p.uptime_hours),
        sources: &s.sources,
        tables,
        columns: &s.columns,
        indexes,
        foreign_keys: &s.foreign_keys,
        constraints: &s.constraints,
        settings: &s.settings,
        statistics: &s.statistics,
        workload_start: s.workload.as_ref().and_then(|w| w.window_start.as_deref()),
    }
}
