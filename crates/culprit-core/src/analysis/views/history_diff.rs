use crate::analysis::indexes::IndexCatalogRows;
use crate::{ChangeEvent, SnapshotDraft as Snapshot};
use culprit_checks::views::history_diff::{HistoryDiffInput, HistorySnapshot};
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

    let prev_snap = previous.map(build_snapshot);
    let curr_snap = build_snapshot(current);

    let non_config_settings = policies.non_config_settings_for(engine.resolved());
    culprit_checks::views::history_diff::diff(
        HistoryDiffInput {
            previous: prev_snap.as_ref(),
            current: &curr_snap,
            same_database: previous.is_some_and(|p| same_database(p, current)),
            profile: engine.profile(),
            grammar: engine.grammar(),
            non_config_settings,
        },
        recorded,
        current.workload.as_ref(),
    )
}

fn build_snapshot(s: &Snapshot) -> HistorySnapshot<'_> {
    HistorySnapshot {
        taken_at: &s.taken_at,
        product: &s.server.product,
        version: &s.server.version,
        started_at: s.server.started_at.as_deref(),
        has_index_usage: s.server.has(Capability::IndexUsage),
        uptime_hours: s.pressure.as_ref().and_then(|p| p.uptime_hours),
        catalog: IndexCatalogRows::compared(s),
        statistics: &s.statistics,
        workload_start: s.workload.as_ref().and_then(|w| w.window_start.as_deref()),
    }
}
