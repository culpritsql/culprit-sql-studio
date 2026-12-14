//! The per-database dashboard, composed from one report: a takeaway, the numbers behind it and the rows to open for
//! each of fourteen tiles. `now` (sessions right now) comes from a live read and is added with [`with_now`].

use crate::{LiveState, Report, SnapshotDraft as Snapshot};
use culprit_checks::views::dashboard::{
    self as portable, database_time as portable_db_time, findings as portable_findings, indexes as portable_indexes,
    plans as portable_plans, right_now as portable_now, top_queries as portable_top_queries,
};
#[cfg(test)]
use culprit_model::Capability;
#[cfg(test)]
use culprit_model::Severity;
use culprit_model::reports::dashboard::{Dashboard, Tile, TileKey};
use culprit_model::{Profile, t};

use culprit_check_kit::workload_finding::window_phrase;

mod deadlocks;
mod health;
pub(crate) mod signal_tiles;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod waits;

#[cfg(test)]
use culprit_checks::views::dashboard::database_time::{Trend, trend, trend_spans};
use culprit_checks::views::dashboard::evidence::{DashboardFindings, DashboardQueries, DashboardReadings};
#[cfg(test)]
use culprit_checks::views::dashboard::waits::in_sentence;
#[cfg(test)]
use culprit_model::finding::DashboardSignalSlot;

fn readings<'a>(source: &crate::ResolvedSnapshot<'a>) -> DashboardReadings<'a> {
    let s = source.wire();
    DashboardReadings {
        access: source.access(),
        wait_policy: crate::native_spec(source.engine()).waits().dashboard,
        server: &s.server,
        pressure: s.pressure.as_ref().map(|pressure| &pressure.base),
        settings: &s.settings,
        sources: &s.sources,
        notes: &s.notes,
    }
}

fn finding_evidence(report: &Report) -> DashboardFindings<'_> {
    DashboardFindings::from_findings(report.findings.iter().map(|finding| &finding.base))
}

/// Choose the native evidence projection once, including the meaning of an empty replica list.
fn operational_tiles(
    snapshot: &Snapshot,
    findings: &DashboardFindings<'_>,
    owner: culprit_model::ResolvedEngine,
    profile: &Profile,
) -> (Tile, Tile) {
    use crate::engines::OperationalDashboard;
    let spec = crate::native_spec(owner);
    if let Some(tiles) = spec.native_operational_tiles(snapshot, findings, profile) {
        return tiles;
    }
    let OperationalDashboard::ReplicaLag { empty_status, empty_message } = spec.operational_dashboard();
    (
        health::health(snapshot, findings, profile),
        signal_tiles::replication(snapshot, findings, empty_status, empty_message, profile),
    )
}

pub fn dashboard_in(source: &crate::ResolvedReport<'_>) -> Dashboard {
    dashboard_with_plans(source, source.snapshot().plans())
}

fn dashboard_with_plans(
    source: &crate::ResolvedReport<'_>,
    plans: culprit_model::engine_access::CheckPlans<'_>,
) -> Dashboard {
    let report = source.wire();
    let engine = source.snapshot().access();
    let policies = source.policies();
    let advice = super::advisor::index_advice_with(source, plans);
    let owner = engine.resolved();
    let profile = engine.profile();
    let s = &report.snapshot;
    let findings = finding_evidence(report);
    let queries = DashboardQueries::from_workload(s.workload.as_ref(), profile, s.workload_absence_problem().is_none());
    let plan_summary = portable_plans::plans(
        &queries,
        plans,
        &s.server,
        policies.short_plan_rule_labels_for(owner),
        |query, input| {
            crate::analysis::plan_advice::query_plan_insights_with_policies(s, query, input, Some(engine), policies)
        },
    );
    let readings = readings(source.snapshot());
    let (health_tile, replication_tile) = operational_tiles(s, &findings, owner, profile);
    let tiles = vec![
        portable_db_time::db_time(&queries),
        portable_findings::findings(s.workload.as_ref(), report.findings.iter().map(|finding| &finding.base)),
        portable_top_queries::top_queries(&queries),
        readings.waits(source.snapshot().waits().as_ref(), s.workload.as_ref()),
        portable_now::not_read(profile),
        health_tile,
        deadlocks::deadlocks(s, &findings, profile, &|ability| engine.refused(ability)),
        portable_indexes::indexes(&advice, s.workload.is_some()),
        plan_summary.tile,
        readings.storage(
            &findings,
            culprit_model::resources::StorageIdentities::new(&s.server.database, s.redaction_stamps.as_ref()),
        ),
        signal_tiles::connections(s, &findings, owner, profile, policies),
        replication_tile,
        signal_tiles::failures(s, &findings, &queries, profile),
        signal_tiles::statistics(report, &findings, owner, plan_summary.total_captured),
    ];
    let mut d = Dashboard {
        connection: s.connection.clone(),
        engine: s.server.engine.clone(),
        product: s.server.product.clone(),
        database: s.server.database.clone(),
        environment: s.environment,
        report_id: s.id.clone(),
        taken_at: s.taken_at.clone(),
        coverage: s
            .workload
            .as_ref()
            .map(|w| t!("view.dashboard.coverage", source = w.source_name(), window = window_phrase(w))),
        headline: String::new(),
        attention: Vec::new(),
        tiles,
    };
    portable::summarize(&mut d);
    d
}

/// Sessions right now: blocking first, then an idle open transaction, then what runs.
pub fn now(profile: &Profile, live: &LiveState) -> Tile {
    portable_now::now(
        profile,
        portable_now::LiveStateInput {
            taken_at: &live.taken_at,
            notes: &live.notes,
            sessions: &live.sessions,
            chains: live.blocking.as_ref().map_or(&[], |blocking| blocking.chains.as_slice()),
            blocking_incomplete: live.blocking_incomplete(),
        },
    )
}

/// Put a live read into the dashboard and re-rank what needs a look.
pub fn with_now(profile: &Profile, d: &mut Dashboard, live: &LiveState) {
    replace_now(d, now(profile, live));
}

/// Sessions couldn't be read: the tile says why and the rest of the dashboard stands.
pub fn without_now(d: &mut Dashboard, reason: &str) {
    replace_now(d, portable_now::without_now_tile(reason));
}

fn replace_now(d: &mut Dashboard, tile: Tile) {
    match d.tiles.iter_mut().find(|t| t.key == TileKey::Now) {
        Some(slot) => *slot = tile,
        None => d.tiles.push(tile),
    }
    portable::summarize(d);
}

/// One shared projection for desktop polling, CLI reads and offline/demo consumers.
pub fn refresh(
    profile: &Profile,
    mut dashboard: Dashboard,
    result: culprit_model::error::Result<LiveState>,
) -> crate::DashboardLive {
    let (live, error) = match result {
        Ok(live) => {
            with_now(profile, &mut dashboard, &live);
            (Some(live), None)
        }
        Err(error) => {
            without_now(&mut dashboard, &error.message);
            (None, Some(error))
        }
    };
    crate::DashboardLive { dashboard, live, error }
}
