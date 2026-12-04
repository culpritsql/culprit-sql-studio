//! The per-database dashboard, composed from one report: a takeaway, the numbers behind it and the rows to open for
//! each of fourteen tiles. `now` (sessions right now) comes from a live read and is added with [`with_now`].
//!
//! Every tile says something on every engine: when an engine, login or scan can't show a signal, the tile is
//! `unavailable` and its takeaway says why, in the engine's own terms.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::{
    Dashboard, Finding, ItemKind, LiveState, QueryStat, Report, Signal, SignalStatus, SignalUnit,
    SnapshotDraft as Snapshot, Tile, TileItem, TileKey, TileMetric, TileStatus, Workload,
};
use culprit_model::finding::DashboardSignalSlot;
use culprit_model::{Capability, Profile, ServerInfo, Severity, WaitScope, format, t};

use crate::analysis::support::{
    app_queries_with_profile, query_handle, statement_handle, top_findings_share, window_phrase,
};

mod database_time;
mod deadlocks;
mod findings;
mod health;
mod indexes;
mod plans;
mod right_now;
pub(crate) mod signal_tiles;
#[cfg(test)]
mod tests;
mod top_queries;
mod waits;

use database_time::*;
use deadlocks::*;
use findings::*;
use health::*;
use indexes::*;
use plans::*;
pub use right_now::*;
pub(crate) use signal_tiles::*;
use top_queries::*;
use waits::*;

/// Below this many hours, per-day figures would be forecasts from a sliver of data (the UI's `PER_DAY_MIN_HOURS`).
const PER_DAY_MIN_HOURS: f64 = 20.0;

/// Most urgent first when two tiles share a status.
const PRIORITY: [TileKey; 14] = [
    TileKey::Now,
    TileKey::DbTime,
    TileKey::Findings,
    TileKey::Statistics,
    TileKey::Failures,
    TileKey::Replication,
    TileKey::Deadlocks,
    TileKey::Storage,
    TileKey::Health,
    TileKey::Connections,
    TileKey::Waits,
    TileKey::Plans,
    TileKey::Indexes,
    TileKey::TopQueries,
];

fn columnar_tile(key: TileKey, contribution: culprit_clickhouse_knowledge::health::DashboardTile) -> Tile {
    use culprit_clickhouse_knowledge::health::DashboardStatus;
    let status = match contribution.status {
        DashboardStatus::Bad => TileStatus::Bad,
        DashboardStatus::Watch => TileStatus::Watch,
        DashboardStatus::Info => TileStatus::Info,
        DashboardStatus::Unavailable => TileStatus::Unavailable,
    };
    let mut tile = Tile::new(key, status, contribution.headline);
    tile.detail = contribution.detail;
    tile
}

/// Choose the native evidence projection once, including the meaning of an empty replica list.
fn operational_tiles(report: &Report, owner: crate::ResolvedEngine, profile: &Profile) -> (Tile, Tile) {
    use crate::engines::OperationalDashboard;
    match crate::native_spec(owner).operational_dashboard() {
        OperationalDashboard::ClickHouseSystemTables => {
            use culprit_clickhouse_knowledge::{health, reads::source_id::CLICKHOUSE_REPLICAS};
            let snapshot = &report.snapshot;
            let worst = worst_finding(report, DashboardSignalSlot::ColumnarHealth)
                .map(|finding| (finding.severity, finding.title.as_str()));
            let health =
                health::dashboard_health(worst, |source| snapshot.source_outcome(source).map(|state| state.state));
            let points: Vec<_> = crate::facts::clickhouse::observations(snapshot).cloned().collect();
            let replication = health::dashboard_replication(
                &points,
                snapshot.source_outcome(CLICKHOUSE_REPLICAS),
                family_in(&snapshot.server, profile),
            );
            (columnar_tile(TileKey::Health, health), columnar_tile(TileKey::Replication, replication))
        }
        OperationalDashboard::ReplicaLag { empty_status, empty_message } => {
            (health(report, profile), replication(report, empty_status, empty_message, profile))
        }
    }
}

pub fn dashboard_in(
    report: &Report,
    engine: crate::EngineAccess,
    plans: crate::CheckPlans<'_>,
) -> crate::Result<Dashboard> {
    let advice = crate::analysis::advisor::index_advice_in(report, engine, plans)?;
    Ok(dashboard_with(
        report,
        engine.resolved().expect("dashboard access is admitted"),
        engine.profile(),
        &advice,
        Some((engine, plans)),
        |ability| engine.refused(ability),
    ))
}

fn dashboard_with(
    report: &Report,
    owner: crate::ResolvedEngine,
    profile: &Profile,
    advice: &crate::IndexAdvice,
    admitted: Option<(crate::EngineAccess, crate::CheckPlans<'_>)>,
    refusal: impl Fn(crate::Ability) -> crate::Error,
) -> Dashboard {
    let s = &report.snapshot;
    let (health, replication) = operational_tiles(report, owner, profile);
    let tiles = vec![
        db_time(s, profile),
        findings(report),
        top_queries(s, profile),
        waits(s, owner, profile),
        not_read(profile),
        health,
        deadlocks(report, profile, &refusal),
        indexes(report, advice),
        plans(s, profile, admitted),
        storage(report, profile),
        connections(report, profile),
        replication,
        failures(report, profile),
        statistics(report, profile, admitted.map(|(_, plans)| plans)),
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
    summarize(&mut d);
    d
}

/// Put a live read into the dashboard and re-rank what needs a look.
pub fn with_now(d: &mut Dashboard, live: &LiveState) {
    let tile = now(live);
    match d.tiles.iter_mut().find(|t| t.key == TileKey::Now) {
        Some(slot) => *slot = tile,
        None => d.tiles.push(tile),
    }
    summarize(d);
}

/// Sessions couldn't be read: the tile says why and the rest of the dashboard stands.
pub fn without_now(d: &mut Dashboard, reason: &str) {
    let mut tile =
        Tile::new(TileKey::Now, TileStatus::Unavailable, t!("view.dashboard.now.unreadable", reason = reason));
    tile.detail = Some(t!("view.dashboard.now.unreadable_detail"));
    match d.tiles.iter_mut().find(|t| t.key == TileKey::Now) {
        Some(slot) => *slot = tile,
        None => d.tiles.push(tile),
    }
    summarize(d);
}

/// One shared projection for desktop polling, CLI reads and offline/demo consumers.
pub fn refresh(mut dashboard: Dashboard, result: crate::Result<LiveState>) -> crate::DashboardLive {
    let (live, error) = match result {
        Ok(live) => {
            with_now(&mut dashboard, &live);
            (Some(live), None)
        }
        Err(error) => {
            without_now(&mut dashboard, &error.message);
            (None, Some(error))
        }
    };
    crate::DashboardLive { dashboard, live, error }
}

fn summarize(d: &mut Dashboard) {
    // Without query statistics, turning them on comes first: only a problem happening right now is more urgent.
    let no_workload = d.tiles.iter().any(|t| t.key == TileKey::DbTime && t.status == TileStatus::Unavailable);
    let rank = |k: TileKey| match k {
        TileKey::Statistics if no_workload => 1,
        TileKey::Now => 0,
        _ => PRIORITY.iter().position(|p| *p == k).unwrap_or(PRIORITY.len()) + 1,
    };
    let mut attention: Vec<&Tile> =
        d.tiles.iter().filter(|t| matches!(t.status, TileStatus::Bad | TileStatus::Watch)).collect();
    attention.sort_by(|a, b| b.status.cmp(&a.status).then(rank(a.key).cmp(&rank(b.key))));
    d.attention = attention.iter().map(|t| t.key).collect();
    d.headline = match attention.first() {
        Some(t) => t.takeaway.clone(),
        None => {
            let missing = d.tiles.iter().filter(|t| t.status == TileStatus::Unavailable).count();
            match missing {
                0 => t!("view.dashboard.headline.nothing"),
                n => t!("view.dashboard.headline.nothing_unavailable", n = n, count = n.to_string()),
            }
        }
    };
}

pub fn family_in(server: &ServerInfo, profile: &Profile) -> &'static str {
    profile.product(&server.product).map_or_else(|| profile.label(), |product| product.label)
}

/// A stretch of time as the dashboard says it: whole days from 47 hours, whole hours from an hour and a half, minutes
/// (at least one) below that.
enum Span {
    Days(f64),
    Hours(f64),
    Minutes(f64),
}

fn span_of(hours: f64) -> Span {
    if hours >= 47.0 {
        Span::Days((hours / 24.0).round())
    } else if hours >= 1.5 {
        Span::Hours(hours.round())
    } else {
        Span::Minutes((hours * 60.0).round().max(1.0))
    }
}

/// "the last day", "the last 6 hours".
fn last(hours: f64) -> String {
    if (hours - 24.0).abs() < 0.5 {
        return t!("view.dashboard.last.day");
    }
    match span_of(hours) {
        Span::Days(n) => t!("view.dashboard.last.days", n = n, count = n.to_string()),
        Span::Hours(n) => t!("view.dashboard.last.hours", n = n, count = n.to_string()),
        Span::Minutes(n) => t!("view.dashboard.last.minutes", n = n, count = n.to_string()),
    }
}

/// "2 days", "7 hours", "1 minute".
fn span(hours: f64) -> String {
    match span_of(hours) {
        Span::Days(n) => t!("view.dashboard.span.days", n = n, count = n.to_string()),
        Span::Hours(n) => t!("view.dashboard.span.hours", n = n, count = n.to_string()),
        Span::Minutes(n) => t!("view.dashboard.span.minutes", n = n, count = n.to_string()),
    }
}

/// A tile with nothing to show without query history: `takeaway` says what that leaves out.
fn no_workload(key: TileKey, takeaway: String) -> Tile {
    let mut t = Tile::new(key, TileStatus::Unavailable, takeaway);
    t.detail = Some(t!("view.dashboard.no_workload.detail", statistics = crate::t!("core.dashboard.tile.statistics")));
    t
}

pub(crate) fn severity_status(s: Severity) -> TileStatus {
    match s {
        Severity::High => TileStatus::Bad,
        Severity::Medium => TileStatus::Watch,
        Severity::Low => TileStatus::Info,
    }
}

fn missing_reason(s: &Snapshot, capability: Capability) -> Option<&crate::MissingCapability> {
    s.server.missing.iter().find(|m| m.capability == capability)
}

fn setting<'a>(s: &'a Snapshot, name: &str) -> Option<&'a str> {
    s.settings.iter().find(|x| x.name.eq_ignore_ascii_case(name)).map(|x| x.value.as_str())
}

fn is_off(value: Option<&str>) -> bool {
    value.is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "off" | "0" | "false" | "no"))
}

/// A signal's value as a person reads it, with its unit.
pub fn signal_value(s: &Signal) -> String {
    match s.unit {
        SignalUnit::Percent => format::percent_value(s.value),
        SignalUnit::PerSecond => t!("view.dashboard.signal.per_second", value = format::count(s.value)),
        SignalUnit::PerHour => t!("view.dashboard.signal.per_hour", value = format::count(s.value)),
        SignalUnit::Count => format::count(s.value),
        SignalUnit::Bytes => format::bytes(s.value),
        SignalUnit::Milliseconds => format::duration(s.value),
        SignalUnit::Seconds => format::duration(s.value * 1000.0),
    }
}

fn signal_status(s: SignalStatus) -> TileStatus {
    match s {
        SignalStatus::Bad => TileStatus::Bad,
        SignalStatus::Watch => TileStatus::Watch,
        SignalStatus::Good => TileStatus::Good,
        SignalStatus::Info => TileStatus::Info,
    }
}
