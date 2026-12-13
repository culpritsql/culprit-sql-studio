//! Core adapter for the dashboard's storage, connections, replication, failures, and query-statistics tiles.

#[cfg(test)]
use culprit_checks::views::dashboard::signal_tiles::coherent_latency;
use culprit_checks::views::dashboard::{
    MetricFormat, TileMetricOutput,
    signal_tiles::{
        self as portable, ConnectionsTileInput, FailuresTileInput, LockedCheckSummary, ReplicationTileInput,
        StatisticsTileInput, StorageTileInput, TileFindingRef,
    },
};
use culprit_model::finding::DashboardSignalSlot;
use culprit_model::{Capability, Profile, format, t};

#[cfg(test)]
use super::severity_status;
use super::{
    ItemKind, Report, Snapshot, Tile, TileItem, TileKey, TileStatus, app_queries_with_profile, check_query_plan,
    map_tile, setting, status_to_output,
};
use crate::Finding;
use culprit_checks::views::dashboard::family_in;
#[cfg(test)]
use culprit_model::{
    FileKind, Severity,
    resources::{FileIo, IoAccounting},
};

#[cfg(test)]
mod io_tests;

/// The worst finding of one dashboard signal slot, for a tile that leads with it.
pub(crate) fn worst_finding(report: &Report, slot: DashboardSignalSlot) -> Option<&Finding> {
    report
        .findings
        .iter()
        .filter(|f| f.facts.signal_slot == Some(slot) && f.is_actionable())
        .rev()
        .max_by_key(|f| f.severity)
}

/// A source problem or collector's note, when it explains why a tile has nothing to show.
pub(super) fn collector_note(s: &Snapshot, names: &[&str]) -> Option<String> {
    s.source_problem(names).or_else(|| {
        s.notes
            .iter()
            .find(|n| names.iter().any(|name| culprit_model::coverage::same_source(name, &n.collector)))
            .map(|n| n.message.to_string())
    })
}

fn finding_ref(f: &Finding) -> TileFindingRef<'_> {
    TileFindingRef {
        id: f.id.as_str(),
        title: &f.title,
        severity: f.severity,
        actionable: f.is_actionable(),
        fix_sql: f.fix.as_ref().and_then(|fix| fix.sql.as_ref()),
    }
}

pub(super) fn storage(report: &Report, profile: &Profile) -> Tile {
    let s = &report.snapshot;
    let family = family_in(&s.server, profile);
    let recorded = s.pressure.as_ref().map_or(&[][..], |pressure| pressure.files.as_slice());
    let missing_reason = profile.missing_storage_latency_reason(
        s.setting("track_io_timing").is_some_and(|setting| setting.is_off()),
        s.server.has(Capability::PerformanceSchema),
        family,
    );
    let file_severity = |reference: &culprit_model::resources::FileReference| {
        report
            .findings
            .iter()
            .filter(|finding| finding.is_actionable() && finding.facts.storage_files.contains(reference))
            .map(|finding| finding.severity)
            .max()
    };
    map_tile(portable::storage(StorageTileInput {
        files: recorded,
        identities: culprit_model::resources::StorageIdentities::new(&s.server.database, s.redaction_stamps.as_ref()),
        database: &s.server.database,
        profile,
        missing_reason,
        collector_note: collector_note(s, &[crate::source_id::FILE_LATENCY, "storage", "files", "signals"]),
        worst_finding: worst_finding(report, DashboardSignalSlot::SlowStorage).map(finding_ref),
        file_severity: &file_severity,
    }))
}

pub(super) fn connections(
    report: &Report,
    owner: culprit_model::ResolvedEngine,
    profile: &Profile,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
) -> Tile {
    let s = &report.snapshot;
    let detail_signal_keys = policies.connection_detail_signals_for(owner);
    map_tile(portable::connections(ConnectionsTileInput {
        signals: s.pressure.as_ref().map(|p| p.signals.as_slice()),
        server_version: &s.server.version,
        profile,
        collector_note: collector_note(
            s,
            &[crate::source_id::CONNECTIONS, crate::source_id::LOGINS, crate::source_id::SESSIONS],
        ),
        worst_finding: worst_finding(report, DashboardSignalSlot::ConnectionChurn).map(finding_ref),
        detail_signal_keys,
    }))
}

pub(super) fn replication(report: &Report, empty_status: TileStatus, empty_message: &str, profile: &Profile) -> Tile {
    let s = &report.snapshot;
    let replicas = s.pressure.as_ref().map(|p| p.replicas.as_slice()).unwrap_or_default();
    let replica_severity = |name: &str| {
        report
            .findings
            .iter()
            .filter(|f| {
                f.facts.signal_slot == Some(DashboardSignalSlot::ReplicaLag)
                    && f.is_actionable()
                    && f.subject.name == name
            })
            .map(|f| f.severity)
            .max()
    };
    map_tile(portable::replication(ReplicationTileInput {
        replicas,
        server: &s.server,
        profile,
        empty_status: status_to_output(empty_status),
        empty_message,
        collector_note: collector_note(s, &[crate::source_id::REPLICATION]),
        worst_finding: worst_finding(report, DashboardSignalSlot::ReplicaLag).map(finding_ref),
        replica_severity: &replica_severity,
    }))
}

pub(super) fn failures(report: &Report, profile: &Profile) -> Tile {
    let s = &report.snapshot;
    if let Some(history) = s.termination_history() {
        use culprit_yugabyte_knowledge::dashboard::{RETAINED_RECORDS, Terminations, visible_terminations};
        let count = history.events.len();
        let view = Terminations {
            source: &history.source,
            start: &history.requested_start,
            end: &history.requested_end,
            visibility: &history.visibility,
            partial: history.partial,
        }
        .summary(count);
        let mut tile = Tile::new(TileKey::Failures, TileStatus::Info, view.headline);
        tile.title = view.title;
        tile.detail = Some(view.detail);
        tile.metrics.push(
            TileMetricOutput::measured("records", RETAINED_RECORDS, Some(count as f64), MetricFormat::Integer).into(),
        );
        tile.items = visible_terminations(&history.events)
            .enumerate()
            .map(|(i, event)| {
                let mut item = TileItem::new(ItemKind::Signal, i.to_string(), event.reason.label());
                item.value = Some(event.ended_at.clone());
                item
            })
            .collect();
        return tile;
    }
    if let Some(reason) = s.source_problem(&[crate::source_id::DOCDB_TERMINATIONS]) {
        let mut tile = Tile::new(
            TileKey::Failures,
            TileStatus::Unavailable,
            t!("view.dashboard.failures.terminations_unavailable"),
        );
        tile.detail = Some(reason);
        return tile;
    }
    if s.log_failures().next().is_some() {
        let total: f64 = s.log_failures().map(|f| f.count).sum();
        let found: Vec<TileFindingRef<'_>> = report
            .findings
            .iter()
            .filter(|f| f.facts.signal_slot == Some(DashboardSignalSlot::LoggedErrors))
            .map(finding_ref)
            .collect();
        return map_tile(portable::logged_errors_tile(total, &found));
    }
    let counted_queries =
        app_queries_with_profile(s, profile).filter_map(|q| q.costs.as_ref()?.unfinished().map(|u| (q, u))).collect();
    let finding_for_query = |query_id: &str| {
        report
            .findings
            .iter()
            .find(|f| {
                f.facts.signal_slot == Some(DashboardSignalSlot::FailingQuery)
                    && f.queries.iter().any(|r| r.id == query_id)
            })
            .map(finding_ref)
    };
    map_tile(portable::failures(FailuresTileInput {
        workload: s.workload.as_ref(),
        server: &s.server,
        profile,
        counted_queries,
        worst_finding: worst_finding(report, DashboardSignalSlot::FailingQuery).map(finding_ref),
        finding_for_query: &finding_for_query,
    }))
}

pub(super) fn statistics(
    report: &Report,
    profile: &Profile,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> Tile {
    let s = &report.snapshot;
    let planned_count = if s.workload.is_some() {
        app_queries_with_profile(s, profile).filter(|q| check_query_plan(q, plans).is_some()).count()
    } else {
        0
    };
    let stats_findings: Vec<TileFindingRef<'_>> = report
        .findings
        .iter()
        .filter(|f| f.facts.cause == Some(culprit_model::finding::FindingCause::StatisticsCapture))
        .map(finding_ref)
        .collect();
    let locked: Vec<LockedCheckSummary<'_>> =
        report.locked.iter().map(|l| LockedCheckSummary { title: &l.check.title, missing: &l.missing }).collect();
    let storage_full_warning = match (
        setting(s, "query_store_options.current_storage_size_mb").and_then(|v| v.parse::<f64>().ok()),
        setting(s, "query_store_options.max_storage_size_mb").and_then(|v| v.parse::<f64>().ok()),
    ) {
        (Some(used), Some(max))
            if max > 0.0
                && used / max >= 0.9
                && !setting(s, "query_store_options.size_based_cleanup_mode_desc")
                    .is_some_and(|v| v.eq_ignore_ascii_case("AUTO")) =>
        {
            Some(t!("view.dashboard.statistics.query_store_full", share = format::percent(used / max)))
        }
        _ => None,
    };
    map_tile(portable::statistics(StatisticsTileInput {
        server: &s.server,
        workload: s.workload.as_ref(),
        profile,
        planned_count,
        stats_findings: &stats_findings,
        locked: &locked,
        storage_full_warning,
        slow_log_note: collector_note(s, &[culprit_model::coverage::sources::WORKLOAD]),
    }))
}
