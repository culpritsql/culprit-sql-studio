//! Core adapter for the dashboard's storage, connections, replication, failures, and query-statistics tiles.

#[cfg(test)]
use culprit_checks::views::dashboard::signal_tiles::coherent_latency;
use culprit_checks::views::dashboard::signal_tiles::{
    self as portable, ConnectionsTileInput, FailuresTileInput, LockedCheckSummary, StatisticsTileInput,
};
use culprit_model::Profile;
use culprit_model::reports::dashboard::Tile;

use super::{DashboardFindings, DashboardQueries, Report};
use crate::SnapshotDraft as Snapshot;
#[cfg(test)]
use culprit_checks::views::dashboard::severity_status;
#[cfg(test)]
use culprit_model::{
    FileKind, Severity,
    resources::{FileIo, IoAccounting},
    t,
};

#[cfg(test)]
mod io_tests;

/// A source problem or collector's note, when it explains why a tile has nothing to show.
pub(super) fn collector_note(s: &Snapshot, names: &[&str]) -> Option<String> {
    s.source_problem(names).or_else(|| {
        s.notes
            .iter()
            .find(|n| names.iter().any(|name| culprit_model::coverage::same_source(name, &n.collector)))
            .map(|n| n.message.to_string())
    })
}

pub(super) fn connections(
    s: &Snapshot,
    findings: &DashboardFindings<'_>,
    owner: culprit_model::ResolvedEngine,
    profile: &Profile,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
) -> Tile {
    let detail_signal_keys = policies.connection_detail_signals_for(owner);
    portable::connections(ConnectionsTileInput {
        signals: s.pressure.as_ref().map(|p| p.signals.as_slice()),
        server_version: &s.server.version,
        profile,
        collector_note: collector_note(
            s,
            &[crate::source_id::CONNECTIONS, crate::source_id::LOGINS, crate::source_id::SESSIONS],
        ),
        findings,
        detail_signal_keys,
    })
}

pub(super) fn failures<P, V, W>(
    s: &Snapshot,
    findings: &DashboardFindings<'_>,
    queries: &DashboardQueries<'_, P, crate::QueryCosts, V, W>,
    profile: &Profile,
) -> Tile {
    let mut failures = s.log_failures().peekable();
    if failures.peek().is_some() {
        return portable::logged_errors_tile(failures.map(|f| f.count).sum(), findings);
    }
    portable::failures(FailuresTileInput { queries, server: &s.server, profile, findings })
}

pub(super) fn statistics(
    report: &Report,
    findings: &DashboardFindings<'_>,
    owner: culprit_model::ResolvedEngine,
    planned_count: usize,
    storage_full_warning: Option<culprit_model::i18n::Message>,
) -> Tile {
    let s = &report.snapshot;
    let profile = owner.spec();
    let locked: Vec<LockedCheckSummary<'_>> =
        report.locked.iter().map(|l| LockedCheckSummary { title: &l.check.title, missing: &l.missing }).collect();
    portable::statistics(StatisticsTileInput {
        server: &s.server,
        workload: s.workload.as_ref(),
        profile,
        planned_count,
        findings,
        locked: &locked,
        storage_full_warning,
        slow_log_note: collector_note(s, &[culprit_model::coverage::sources::WORKLOAD]),
    })
}
