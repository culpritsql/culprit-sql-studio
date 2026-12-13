use crate::{ChangeEvent, SnapshotDraft as Snapshot};
use culprit_check_kit::index_definition::IndexDefinitionMatch;
use culprit_checks::views::history_diff::{
    HistoryDiffInput, HistoryEvent, HistoryIndex, HistoryQuery, HistorySnapshot, HistoryTable, HistoryWorkload,
    RecordedEventView,
};
use culprit_model::Capability;
use culprit_model::LocalizedText;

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

    let recorded_views: Vec<RecordedEventView<'_>> = recorded
        .iter()
        .map(|event| RecordedEventView {
            kind: event.kind,
            action: event.action,
            at: &event.at,
            start: event.start(),
            end: event.end(),
            table: event.table.as_deref(),
            object: event.object.as_deref(),
        })
        .collect();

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
    let grammar = || engine.grammar();

    let plan = culprit_checks::views::history_diff::diff(
        HistoryDiffInput {
            previous: prev_snap.as_ref(),
            current: &curr_snap,
            same_database: previous.is_some_and(|p| same_database(p, current)),
            profile: engine.profile(),
            grammar: &grammar,
            non_config_settings,
            foreign_key_sources,
            constraint_sources,
            compare_sharding: &compare_sharding,
        },
        &recorded_views,
    );

    let mut out: Vec<ChangeEvent> = plan.scan_events.into_iter().map(map_event).collect();
    let mut recorded_slots: Vec<Option<ChangeEvent>> = recorded.into_iter().map(Some).collect();
    for idx in plan.kept_recorded {
        if let Some(event) = recorded_slots.get_mut(idx).and_then(Option::take) {
            out.push(event);
        }
    }
    let mut out = culprit_model::events::reconcile_records(out);
    out.sort_by(|a, b| a.start().total_cmp(&b.start()));
    out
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
        workload: s.workload.as_ref().map(|w| HistoryWorkload {
            windowed: w.is_windowed(),
            window_start: w.window_start.as_deref(),
            source: &w.source,
            source_message: w.source_message(),
            queries: w.queries.iter().map(|q| HistoryQuery { text: &q.text, total_time_ms: q.total_time_ms }).collect(),
        }),
    }
}

fn map_event(event: HistoryEvent) -> ChangeEvent {
    ChangeEvent {
        id: event.id,
        kind: event.kind,
        source: event.source,
        action: event.action,
        at: event.at,
        after: event.after,
        until: None,
        title: LocalizedText::new(event.title),
        detail: event.detail.map(LocalizedText::new),
        table: event.table,
        object: event.object,
        minor: event.minor,
        by: None,
        mark_id: None,
        job_execution: None,
    }
}
