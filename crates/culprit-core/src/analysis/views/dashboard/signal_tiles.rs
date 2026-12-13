//! Core adapter for the dashboard's storage, connections, replication, failures, and query-statistics tiles.

#[cfg(test)]
use culprit_checks::views::dashboard::signal_tiles::coherent_latency;
use culprit_checks::views::dashboard::signal_tiles::{
    self as portable, ConnectionsTileInput, FailuresTileInput, LockedCheckSummary, ReplicationTileInput,
    StatisticsTileInput, StorageTileInput,
};
use culprit_model::reports::dashboard::{Tile, TileStatus};
use culprit_model::{Capability, Profile};

use super::{DashboardFindings, Report, Snapshot, app_queries_with_profile, check_query_plan};
use culprit_checks::views::dashboard::family_in;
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

pub(super) fn storage(s: &Snapshot, findings: &DashboardFindings<'_>, profile: &Profile) -> Tile {
    let family = family_in(&s.server, profile);
    let recorded = s.pressure.as_ref().map_or(&[][..], |pressure| pressure.files.as_slice());
    let missing_reason = profile.missing_storage_latency_reason(
        s.setting("track_io_timing").is_some_and(|setting| setting.is_off()),
        s.server.has(Capability::PerformanceSchema),
        family,
    );
    portable::storage(StorageTileInput {
        files: recorded,
        identities: culprit_model::resources::StorageIdentities::new(&s.server.database, s.redaction_stamps.as_ref()),
        database: &s.server.database,
        profile,
        missing_reason,
        collector_note: collector_note(s, &[crate::source_id::FILE_LATENCY, "storage", "files", "signals"]),
        findings,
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

pub(super) fn replication(
    s: &Snapshot,
    findings: &DashboardFindings<'_>,
    empty_status: TileStatus,
    empty_message: &str,
    profile: &Profile,
) -> Tile {
    let replicas = s.pressure.as_ref().map(|p| p.replicas.as_slice()).unwrap_or_default();
    portable::replication(ReplicationTileInput {
        replicas,
        server: &s.server,
        profile,
        empty_status,
        empty_message,
        collector_note: collector_note(s, &[crate::source_id::REPLICATION]),
        findings,
    })
}

pub(super) fn failures(s: &Snapshot, findings: &DashboardFindings<'_>, profile: &Profile) -> Tile {
    if let Some(tile) = culprit_yugabyte_knowledge::dashboard::terminations(s.termination_history(), &s.sources) {
        return tile;
    }
    let mut failures = s.log_failures().peekable();
    if failures.peek().is_some() {
        return portable::logged_errors_tile(failures.map(|f| f.count).sum(), findings);
    }
    let counted_queries =
        app_queries_with_profile(s, profile).filter_map(|q| q.costs.as_ref()?.unfinished().map(|u| (q, u))).collect();
    portable::failures(FailuresTileInput {
        workload: s.workload.as_ref(),
        server: &s.server,
        profile,
        counted_queries,
        findings,
    })
}

pub(super) fn statistics(
    report: &Report,
    findings: &DashboardFindings<'_>,
    owner: culprit_model::ResolvedEngine,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> Tile {
    let s = &report.snapshot;
    let profile = owner.spec();
    let planned_count = if s.workload.is_some() {
        app_queries_with_profile(s, profile).filter(|q| check_query_plan(q, plans).is_some()).count()
    } else {
        0
    };
    let locked: Vec<LockedCheckSummary<'_>> =
        report.locked.iter().map(|l| LockedCheckSummary { title: &l.check.title, missing: &l.missing }).collect();
    portable::statistics(StatisticsTileInput {
        server: &s.server,
        workload: s.workload.as_ref(),
        profile,
        planned_count,
        findings,
        locked: &locked,
        storage_full_warning: crate::native_spec(owner).statistics_storage_warning(&s.settings),
        slow_log_note: collector_note(s, &[culprit_model::coverage::sources::WORKLOAD]),
    })
}
