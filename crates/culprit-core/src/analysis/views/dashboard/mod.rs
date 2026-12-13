//! The per-database dashboard, composed from one report: a takeaway, the numbers behind it and the rows to open for
//! each of fourteen tiles. `now` (sessions right now) comes from a live read and is added with [`with_now`].

use crate::{LiveState, Report, SnapshotDraft as Snapshot};
use culprit_checks::views::dashboard::{
    self as portable, database_time as portable_db_time, findings as portable_findings, indexes as portable_indexes,
    plans as portable_plans, right_now as portable_now, top_queries as portable_top_queries,
};
#[cfg(test)]
use culprit_model::Severity;
use culprit_model::reports::advice::{CandidateSource, IndexAdvice};
use culprit_model::reports::dashboard::{Dashboard, Tile, TileKey};
use culprit_model::{Capability, Profile, t};

use crate::analysis::support::{app_queries_with_profile, check_query_plan, top_findings_share};
use culprit_check_kit::workload_finding::window_phrase;

mod deadlocks;
mod health;
pub(crate) mod signal_tiles;
#[cfg(test)]
mod tests;
mod waits;

#[cfg(test)]
use culprit_checks::views::dashboard::database_time::{Trend, trend, trend_spans};
#[cfg(test)]
use culprit_checks::views::dashboard::waits::in_sentence;
#[cfg(test)]
use culprit_model::finding::DashboardSignalSlot;
pub(crate) use signal_tiles::worst_finding;

/// Choose the native evidence projection once, including the meaning of an empty replica list.
fn operational_tiles(report: &Report, owner: culprit_model::ResolvedEngine, profile: &Profile) -> (Tile, Tile) {
    use crate::engines::OperationalDashboard;
    let spec = crate::native_spec(owner);
    if let Some(tiles) = spec.native_operational_tiles(report, profile) {
        return tiles;
    }
    let OperationalDashboard::ReplicaLag { empty_status, empty_message } = spec.operational_dashboard();
    (health::health(report, profile), signal_tiles::replication(report, empty_status, empty_message, profile))
}

pub fn dashboard_in(
    report: &Report,
    engine: culprit_model::engine_access::EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'_>,
) -> culprit_model::error::Result<Dashboard> {
    dashboard_with_policies(report, engine, plans, crate::engines::builtin_analysis_policies())
}

pub fn dashboard_with_policies(
    report: &Report,
    engine: culprit_model::engine_access::EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'_>,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
) -> culprit_model::error::Result<Dashboard> {
    let advice = crate::analysis::advisor::index_advice_in(report, engine, plans)?;
    Ok(dashboard_with(
        report,
        engine.resolved(),
        engine.profile(),
        &advice,
        Some((engine, plans)),
        policies,
        |ability| engine.refused(ability),
    ))
}

fn dashboard_with(
    report: &Report,
    owner: culprit_model::ResolvedEngine,
    profile: &Profile,
    advice: &IndexAdvice,
    admitted: Option<(culprit_model::engine_access::EngineAccess, culprit_model::engine_access::CheckPlans<'_>)>,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
    refusal: impl Fn(culprit_model::Ability) -> culprit_model::error::Error,
) -> Dashboard {
    let s = &report.snapshot;
    let (health_tile, replication_tile) = operational_tiles(report, owner, profile);
    let tiles = vec![
        db_time_tile(s, profile),
        findings_tile(report),
        top_queries_tile(s, profile),
        waits::waits(s, owner, profile),
        portable_now::not_read(profile),
        health_tile,
        deadlocks::deadlocks(report, profile, &refusal),
        indexes_tile(report, advice),
        plans_tile(s, owner, profile, admitted, policies),
        signal_tiles::storage(report, profile),
        signal_tiles::connections(report, owner, profile, policies),
        replication_tile,
        signal_tiles::failures(report, profile),
        signal_tiles::statistics(report, profile, admitted.map(|(_, plans)| plans)),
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
    let sessions: Vec<portable_now::LiveSessionInput<'_>> = live
        .sessions
        .iter()
        .map(|s| portable_now::LiveSessionInput {
            id: &s.id,
            state: &s.state,
            activity: s.activity_in(profile),
            command: s.command.as_deref(),
            sql: s.sql.as_deref(),
            elapsed_ms: s.elapsed_ms,
            transaction_ms: s.transaction_ms,
            blocked_by: s.blocked_by.as_deref(),
            wait_ms: s.wait_ms,
        })
        .collect();
    let chains: Vec<portable_now::BlockingChainInput<'_>> = live
        .blocking
        .as_ref()
        .map(|b| {
            b.chains
                .iter()
                .map(|c| portable_now::BlockingChainInput {
                    head: &c.head,
                    waiters: c.waiters as usize,
                    longest_wait_ms: c.longest_wait_ms,
                    headline: &c.headline,
                })
                .collect()
        })
        .unwrap_or_default();
    let input = portable_now::LiveStateInput {
        taken_at: &live.taken_at,
        notes: &live.notes,
        sessions: &sessions,
        chains: &chains,
        blocking_incomplete: live.blocking_incomplete(),
    };
    portable_now::now(&input)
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

fn db_time_tile(s: &Snapshot, profile: &Profile) -> Tile {
    let active = app_queries_with_profile(s, profile).filter(|q| !crate::analysis::query_is_history(s, q));
    portable_db_time::db_time(s.workload.as_ref(), active, |p| (p.id.as_str(), p.first_seen.as_deref()))
}

fn findings_tile(report: &Report) -> Tile {
    let bases: Vec<_> = report.findings.iter().map(|f| &f.base).collect();
    let active = report.findings.iter().filter(|f| f.is_actionable());
    let touched_share = top_findings_share(&report.snapshot, active.clone()).unwrap_or(0.0);
    let top_cost = crate::analysis::support::top_findings_cost(&report.snapshot, active);
    let stopped_by_first_scan =
        report.snapshot.workload.as_ref().is_some_and(|w| {
            report.findings.iter().filter(|f| f.inactive).all(|f| {
                f.last_seen.as_deref().is_some_and(|last| culprit_checks::refine::last_ran_by_first_scan(w, last))
            })
        });
    portable_findings::findings(portable_findings::FindingsTileInput {
        findings: &bases,
        window_phrase: report.snapshot.workload.as_ref().map(window_phrase),
        touched_share,
        top_cost,
        stopped_by_first_scan,
    })
}

fn top_queries_tile(s: &Snapshot, profile: &Profile) -> Tile {
    let candidates = app_queries_with_profile(s, profile)
        .map(|q| portable_top_queries::TopQueryCandidate {
            query: q,
            is_history: crate::analysis::query_is_history(s, q),
            stopped: crate::analysis::query_stopped(s, q).is_some(),
            ran_once: culprit_check_kit::evidence::ran_once(q),
        })
        .collect();
    portable_top_queries::top_queries(s.workload.as_ref(), candidates)
}

fn indexes_tile(report: &Report, advice: &IndexAdvice) -> Tile {
    let candidates: Vec<portable_indexes::IndexTileCandidate<'_>> = advice
        .candidates
        .iter()
        .map(|c| portable_indexes::IndexTileCandidate {
            schema: &c.schema,
            table: &c.table,
            keys: &c.keys,
            is_foreign_key: c.source == CandidateSource::ForeignKey,
            db_time_share: c.db_time_share,
            queries: c.queries.iter().map(|q| portable_indexes::IndexTileQuery { id: &q.id, share: q.share }).collect(),
            finding_id: c.finding_id.as_deref(),
        })
        .collect();
    let cleanups: Vec<portable_indexes::IndexTileCleanup<'_>> = advice
        .cleanups
        .iter()
        .map(|c| portable_indexes::IndexTileCleanup {
            schema: &c.schema,
            table: &c.table,
            index: &c.index,
            size_bytes: c.size_bytes,
            finding_id: c.finding_id.as_deref(),
        })
        .collect();
    portable_indexes::indexes(portable_indexes::IndexesTileInput {
        has_workload: report.snapshot.workload.is_some(),
        candidates: &candidates,
        cleanups: &cleanups,
        tables_count: advice.tables.len(),
        counters: &advice.counters,
        first_note: advice.notes.first().map(String::as_str),
    })
}

fn plans_tile(
    s: &Snapshot,
    owner: culprit_model::ResolvedEngine,
    profile: &Profile,
    admitted: Option<(culprit_model::engine_access::EngineAccess, culprit_model::engine_access::CheckPlans<'_>)>,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
) -> Tile {
    let Some(w) = &s.workload else {
        return portable::no_workload(TileKey::Plans, t!("view.dashboard.no_workload.plans"));
    };
    let (access, plans) = admitted.unzip();
    let captured: Vec<_> =
        app_queries_with_profile(s, profile).filter_map(|q| Some((q, check_query_plan(q, plans)?))).collect();
    let total_captured = captured.len();
    let active_plans: Vec<portable_plans::QueryPlanInsightsInput<'_>> = captured
        .into_iter()
        .filter(|(q, _)| !crate::analysis::query_is_history(s, q))
        .map(|(q, input)| {
            let reading =
                crate::analysis::plan_advice::query_plan_insights_with_policies(s, q, input, access, policies);
            portable_plans::QueryPlanInsightsInput {
                query_id: &q.id,
                total_time_ms: q.total_time_ms,
                share: w.statement_share(q),
                items: reading
                    .items
                    .into_iter()
                    .map(|i| portable_plans::PlanInsightEntry { rule: i.rule, severity: i.severity })
                    .collect(),
            }
        })
        .collect();
    let missing_reason = [Capability::QueryPlans, Capability::EstimatedPlans, Capability::GenericPlans]
        .into_iter()
        .find_map(|c| missing_reason(s, c))
        .map(|m| m.reason.to_string());
    let owner_short_rule_labels = policies.short_plan_rule_labels_for(owner);
    portable_plans::plans(portable_plans::PlansTileInput {
        has_workload: true,
        total_captured,
        active_plans,
        missing_reason,
        min_share: crate::analysis::queries::MIN_SHARE,
        owner_short_rule_labels,
    })
}

pub(super) fn missing_reason(s: &Snapshot, capability: Capability) -> Option<&culprit_model::MissingCapability> {
    s.server.missing.iter().find(|m| m.capability == capability)
}

pub(super) fn setting<'a>(s: &'a Snapshot, name: &str) -> Option<&'a str> {
    s.settings.iter().find(|x| x.name.eq_ignore_ascii_case(name)).map(|x| x.value.as_str())
}
