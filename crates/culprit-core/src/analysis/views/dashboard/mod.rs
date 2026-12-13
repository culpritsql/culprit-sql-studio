//! The per-database dashboard, composed from one report: a takeaway, the numbers behind it and the rows to open for
//! each of fourteen tiles. `now` (sessions right now) comes from a live read and is added with [`with_now`].

use crate::{
    Dashboard, ItemKind, LiveState, Report, SnapshotDraft as Snapshot, Tile, TileItem, TileKey, TileMetric, TileStatus,
};
use culprit_checks::views::dashboard::{
    self as portable, ItemKindOutput, TileItemOutput, TileKeyOutput, TileMetricOutput, TileOutput, TileStatusOutput,
    database_time as portable_db_time, findings as portable_findings, indexes as portable_indexes,
    plans as portable_plans, right_now as portable_now, top_queries as portable_top_queries,
};
#[cfg(test)]
use culprit_model::Severity;
use culprit_model::reports::advice::{CandidateSource, IndexAdvice};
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
        map_tile(portable_now::not_read(profile)),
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
    d.summarize();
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
    map_tile(portable_now::now(&input))
}

/// Put a live read into the dashboard and re-rank what needs a look.
pub fn with_now(profile: &Profile, d: &mut Dashboard, live: &LiveState) {
    let tile = now(profile, live);
    match d.tiles.iter_mut().find(|t| t.key == TileKey::Now) {
        Some(slot) => *slot = tile,
        None => d.tiles.push(tile),
    }
    d.summarize();
}

/// Sessions couldn't be read: the tile says why and the rest of the dashboard stands.
pub fn without_now(d: &mut Dashboard, reason: &str) {
    let tile = map_tile(portable_now::without_now_tile(reason));
    match d.tiles.iter_mut().find(|t| t.key == TileKey::Now) {
        Some(slot) => *slot = tile,
        None => d.tiles.push(tile),
    }
    d.summarize();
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

impl Dashboard {
    /// Rank the current tiles after a live refresh or a change to the publishable takeaways.
    pub fn summarize(&mut self) {
        let tiles: Vec<TileOutput> = self.tiles.iter().map(tile_to_output).collect();
        let (attention, headline) = portable::summarize_tiles(&tiles);
        self.attention = attention.into_iter().map(map_key).collect();
        self.headline = headline;
    }
}

fn db_time_tile(s: &Snapshot, profile: &Profile) -> Tile {
    let active = app_queries_with_profile(s, profile).filter(|q| !crate::analysis::query_is_history(s, q));
    map_tile(portable_db_time::db_time(s.workload.as_ref(), active, |p| (p.id.as_str(), p.first_seen.as_deref())))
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
    map_tile(portable_findings::findings(portable_findings::FindingsTileInput {
        findings: &bases,
        window_phrase: report.snapshot.workload.as_ref().map(window_phrase),
        touched_share,
        top_cost,
        stopped_by_first_scan,
    }))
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
    map_tile(portable_top_queries::top_queries(s.workload.as_ref(), candidates))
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
    map_tile(portable_indexes::indexes(portable_indexes::IndexesTileInput {
        has_workload: report.snapshot.workload.is_some(),
        candidates: &candidates,
        cleanups: &cleanups,
        tables_count: advice.tables.len(),
        counters: &advice.counters,
        first_note: advice.notes.first().map(String::as_str),
    }))
}

fn plans_tile(
    s: &Snapshot,
    owner: culprit_model::ResolvedEngine,
    profile: &Profile,
    admitted: Option<(culprit_model::engine_access::EngineAccess, culprit_model::engine_access::CheckPlans<'_>)>,
    policies: &culprit_check_kit::engine_policy::AnalysisPolicies,
) -> Tile {
    let Some(w) = &s.workload else {
        return map_tile(portable::no_workload(TileKeyOutput::Plans, t!("view.dashboard.no_workload.plans")));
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
    map_tile(portable_plans::plans(portable_plans::PlansTileInput {
        has_workload: true,
        total_captured,
        active_plans,
        missing_reason,
        min_share: crate::analysis::queries::MIN_SHARE,
        owner_short_rule_labels,
    }))
}

#[cfg(test)]
pub(crate) fn severity_status(s: Severity) -> TileStatus {
    map_status(portable::severity_status(s))
}

pub(super) fn missing_reason(s: &Snapshot, capability: Capability) -> Option<&culprit_model::MissingCapability> {
    s.server.missing.iter().find(|m| m.capability == capability)
}

pub(super) fn setting<'a>(s: &'a Snapshot, name: &str) -> Option<&'a str> {
    s.settings.iter().find(|x| x.name.eq_ignore_ascii_case(name)).map(|x| x.value.as_str())
}

pub(super) fn map_key(k: TileKeyOutput) -> TileKey {
    match k {
        TileKeyOutput::DbTime => TileKey::DbTime,
        TileKeyOutput::Findings => TileKey::Findings,
        TileKeyOutput::TopQueries => TileKey::TopQueries,
        TileKeyOutput::Waits => TileKey::Waits,
        TileKeyOutput::Now => TileKey::Now,
        TileKeyOutput::Health => TileKey::Health,
        TileKeyOutput::Deadlocks => TileKey::Deadlocks,
        TileKeyOutput::Indexes => TileKey::Indexes,
        TileKeyOutput::Plans => TileKey::Plans,
        TileKeyOutput::Statistics => TileKey::Statistics,
        TileKeyOutput::Storage => TileKey::Storage,
        TileKeyOutput::Connections => TileKey::Connections,
        TileKeyOutput::Replication => TileKey::Replication,
        TileKeyOutput::Failures => TileKey::Failures,
    }
}

pub(super) fn key_to_output(k: TileKey) -> TileKeyOutput {
    match k {
        TileKey::DbTime => TileKeyOutput::DbTime,
        TileKey::Findings => TileKeyOutput::Findings,
        TileKey::TopQueries => TileKeyOutput::TopQueries,
        TileKey::Waits => TileKeyOutput::Waits,
        TileKey::Now => TileKeyOutput::Now,
        TileKey::Health => TileKeyOutput::Health,
        TileKey::Deadlocks => TileKeyOutput::Deadlocks,
        TileKey::Indexes => TileKeyOutput::Indexes,
        TileKey::Plans => TileKeyOutput::Plans,
        TileKey::Statistics => TileKeyOutput::Statistics,
        TileKey::Storage => TileKeyOutput::Storage,
        TileKey::Connections => TileKeyOutput::Connections,
        TileKey::Replication => TileKeyOutput::Replication,
        TileKey::Failures => TileKeyOutput::Failures,
    }
}

pub(super) fn map_status(s: TileStatusOutput) -> TileStatus {
    match s {
        TileStatusOutput::Good => TileStatus::Good,
        TileStatusOutput::Info => TileStatus::Info,
        TileStatusOutput::Unavailable => TileStatus::Unavailable,
        TileStatusOutput::Watch => TileStatus::Watch,
        TileStatusOutput::Bad => TileStatus::Bad,
    }
}

pub(super) fn status_to_output(s: TileStatus) -> TileStatusOutput {
    match s {
        TileStatus::Good => TileStatusOutput::Good,
        TileStatus::Info => TileStatusOutput::Info,
        TileStatus::Unavailable => TileStatusOutput::Unavailable,
        TileStatus::Watch => TileStatusOutput::Watch,
        TileStatus::Bad => TileStatusOutput::Bad,
    }
}

fn map_item_kind(k: ItemKindOutput) -> ItemKind {
    match k {
        ItemKindOutput::Query => ItemKind::Query,
        ItemKindOutput::Finding => ItemKind::Finding,
        ItemKindOutput::Wait => ItemKind::Wait,
        ItemKindOutput::Signal => ItemKind::Signal,
        ItemKindOutput::Session => ItemKind::Session,
        ItemKindOutput::Deadlock => ItemKind::Deadlock,
        ItemKindOutput::IndexAdd => ItemKind::IndexAdd,
        ItemKindOutput::IndexCleanup => ItemKind::IndexCleanup,
        ItemKindOutput::Rule => ItemKind::Rule,
        ItemKindOutput::PlanChange => ItemKind::PlanChange,
        ItemKindOutput::Capability => ItemKind::Capability,
    }
}

fn item_kind_to_output(k: ItemKind) -> ItemKindOutput {
    match k {
        ItemKind::Query => ItemKindOutput::Query,
        ItemKind::Finding => ItemKindOutput::Finding,
        ItemKind::Wait => ItemKindOutput::Wait,
        ItemKind::Signal => ItemKindOutput::Signal,
        ItemKind::Session => ItemKindOutput::Session,
        ItemKind::Deadlock => ItemKindOutput::Deadlock,
        ItemKind::IndexAdd => ItemKindOutput::IndexAdd,
        ItemKind::IndexCleanup => ItemKindOutput::IndexCleanup,
        ItemKind::Rule => ItemKindOutput::Rule,
        ItemKind::PlanChange => ItemKindOutput::PlanChange,
        ItemKind::Capability => ItemKindOutput::Capability,
    }
}

pub(super) fn map_tile(t: TileOutput) -> Tile {
    Tile {
        key: map_key(t.key),
        title: t.title,
        status: map_status(t.status),
        takeaway: t.takeaway,
        detail: t.detail,
        metrics: t.metrics.into_iter().map(TileMetric::from).collect(),
        items: t
            .items
            .into_iter()
            .map(|i: TileItemOutput| TileItem {
                kind: map_item_kind(i.kind),
                id: i.id,
                label: i.label,
                value: i.value,
                share: i.share,
                status: i.status.map(map_status),
                query_id: i.query_id,
                finding_id: i.finding_id,
                at: i.at,
            })
            .collect(),
        fix_sql: t.fix_sql,
        next: t.next,
    }
}

pub(super) fn tile_to_output(t: &Tile) -> TileOutput {
    TileOutput {
        key: key_to_output(t.key),
        title: t.title.clone(),
        status: status_to_output(t.status),
        takeaway: t.takeaway.clone(),
        detail: t.detail.clone(),
        metrics: t
            .metrics
            .iter()
            .map(|m| TileMetricOutput {
                key: m.key.clone(),
                label: m.label.clone(),
                value: m.value,
                text: m.text.clone(),
                definition: m.definition,
            })
            .collect(),
        items: t
            .items
            .iter()
            .map(|i| TileItemOutput {
                kind: item_kind_to_output(i.kind),
                id: i.id.clone(),
                label: i.label.clone(),
                value: i.value.clone(),
                share: i.share,
                status: i.status.map(status_to_output),
                query_id: i.query_id.clone(),
                finding_id: i.finding_id.clone(),
                at: i.at.clone(),
            })
            .collect(),
        fix_sql: t.fix_sql.clone(),
        next: t.next.clone(),
    }
}
