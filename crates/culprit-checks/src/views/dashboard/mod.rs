//! Portable per-database dashboard composition: fourteen tiles, headline ranking,
//! span formatting, and live-state tile builders.

use culprit_model::{
    EngineId, Environment, Profile, ServerInfo, Severity, format,
    resources::{Signal, SignalStatus, SignalUnit},
    t,
};

pub mod database_time;
pub mod deadlocks;
pub mod findings;
pub mod health;
pub mod indexes;
pub mod plans;
pub mod right_now;
pub mod signal_tiles;
pub mod top_queries;
pub mod waits;

/// Below this many hours, per-day figures would be forecasts from a sliver of data.
pub const PER_DAY_MIN_HOURS: f64 = 20.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TileKeyOutput {
    DbTime,
    Findings,
    TopQueries,
    Waits,
    Now,
    Health,
    Deadlocks,
    Indexes,
    Plans,
    Statistics,
    Storage,
    Connections,
    Replication,
    Failures,
}

impl TileKeyOutput {
    pub fn label(self) -> String {
        match self {
            Self::DbTime => t!("core.dashboard.tile.db_time"),
            Self::Findings => t!("core.dashboard.tile.findings"),
            Self::TopQueries => t!("core.dashboard.tile.top_queries"),
            Self::Waits => t!("core.dashboard.tile.waits"),
            Self::Now => t!("core.dashboard.tile.now"),
            Self::Health => t!("core.dashboard.tile.health"),
            Self::Deadlocks => t!("core.dashboard.tile.deadlocks"),
            Self::Indexes => t!("core.dashboard.tile.indexes"),
            Self::Plans => t!("core.dashboard.tile.plans"),
            Self::Statistics => t!("core.dashboard.tile.statistics"),
            Self::Storage => t!("core.dashboard.tile.storage"),
            Self::Connections => t!("core.dashboard.tile.connections"),
            Self::Replication => t!("core.dashboard.tile.replication"),
            Self::Failures => t!("core.dashboard.tile.failures"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TileStatusOutput {
    Good,
    Info,
    Unavailable,
    Watch,
    Bad,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemKindOutput {
    Query,
    Finding,
    Wait,
    Signal,
    Session,
    Deadlock,
    IndexAdd,
    IndexCleanup,
    Rule,
    PlanChange,
    Capability,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TileMetricOutput {
    pub key: String,
    pub label: String,
    pub value: Option<f64>,
    pub text: String,
}

impl TileMetricOutput {
    pub fn new(key: &str, label: &str, value: Option<f64>, text: impl Into<String>) -> Self {
        Self { key: key.into(), label: label.into(), value, text: text.into() }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TileItemOutput {
    pub kind: ItemKindOutput,
    pub id: String,
    pub label: String,
    pub value: Option<String>,
    pub share: Option<f64>,
    pub status: Option<TileStatusOutput>,
    pub query_id: Option<String>,
    pub finding_id: Option<String>,
    pub at: Option<String>,
}

impl TileItemOutput {
    pub fn new(kind: ItemKindOutput, id: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            kind,
            id: id.into(),
            label: label.into(),
            value: None,
            share: None,
            status: None,
            query_id: None,
            finding_id: None,
            at: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TileOutput {
    pub key: TileKeyOutput,
    pub title: String,
    pub status: TileStatusOutput,
    pub takeaway: String,
    pub detail: Option<String>,
    pub metrics: Vec<TileMetricOutput>,
    pub items: Vec<TileItemOutput>,
    pub fix_sql: Option<culprit_model::SuggestedSql>,
    pub next: Option<String>,
}

impl TileOutput {
    pub fn new(key: TileKeyOutput, status: TileStatusOutput, takeaway: impl Into<String>) -> Self {
        Self {
            key,
            title: key.label(),
            status,
            takeaway: takeaway.into(),
            detail: None,
            metrics: Vec::new(),
            items: Vec::new(),
            fix_sql: None,
            next: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DashboardOutput {
    pub connection: String,
    pub engine: EngineId,
    pub product: String,
    pub database: String,
    pub environment: Environment,
    pub report_id: String,
    pub taken_at: String,
    pub coverage: Option<String>,
    pub headline: String,
    pub attention: Vec<TileKeyOutput>,
    pub tiles: Vec<TileOutput>,
}

/// Most urgent first when two tiles share a status.
pub const PRIORITY: [TileKeyOutput; 14] = [
    TileKeyOutput::Now,
    TileKeyOutput::DbTime,
    TileKeyOutput::Findings,
    TileKeyOutput::Statistics,
    TileKeyOutput::Failures,
    TileKeyOutput::Replication,
    TileKeyOutput::Deadlocks,
    TileKeyOutput::Storage,
    TileKeyOutput::Health,
    TileKeyOutput::Connections,
    TileKeyOutput::Waits,
    TileKeyOutput::Plans,
    TileKeyOutput::Indexes,
    TileKeyOutput::TopQueries,
];

/// Compute attention ordering and headline from the dashboard's tiles.
pub fn summarize_tiles(tiles: &[TileOutput]) -> (Vec<TileKeyOutput>, String) {
    // Without query statistics, turning them on comes first: only a problem happening right now is more urgent.
    let no_workload = tiles.iter().any(|t| t.key == TileKeyOutput::DbTime && t.status == TileStatusOutput::Unavailable);
    let rank = |k: TileKeyOutput| match k {
        TileKeyOutput::Statistics if no_workload => 1,
        TileKeyOutput::Now => 0,
        _ => PRIORITY.iter().position(|p| *p == k).unwrap_or(PRIORITY.len()) + 1,
    };
    let mut attention: Vec<&TileOutput> =
        tiles.iter().filter(|t| matches!(t.status, TileStatusOutput::Bad | TileStatusOutput::Watch)).collect();
    attention.sort_by(|a, b| b.status.cmp(&a.status).then(rank(a.key).cmp(&rank(b.key))));
    let attention_keys: Vec<TileKeyOutput> = attention.iter().map(|t| t.key).collect();
    let headline = match attention.first() {
        Some(t) => t.takeaway.clone(),
        None => {
            let missing = tiles.iter().filter(|t| t.status == TileStatusOutput::Unavailable).count();
            match missing {
                0 => t!("view.dashboard.headline.nothing"),
                n => t!("view.dashboard.headline.nothing_unavailable", n = n, count = n.to_string()),
            }
        }
    };
    (attention_keys, headline)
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
pub fn last(hours: f64) -> String {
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
pub fn span(hours: f64) -> String {
    match span_of(hours) {
        Span::Days(n) => t!("view.dashboard.span.days", n = n, count = n.to_string()),
        Span::Hours(n) => t!("view.dashboard.span.hours", n = n, count = n.to_string()),
        Span::Minutes(n) => t!("view.dashboard.span.minutes", n = n, count = n.to_string()),
    }
}

/// A tile with nothing to show without query history: `takeaway` says what that leaves out.
pub fn no_workload(key: TileKeyOutput, takeaway: String) -> TileOutput {
    let mut tile = TileOutput::new(key, TileStatusOutput::Unavailable, takeaway);
    tile.detail = Some(t!("view.dashboard.no_workload.detail", statistics = t!("core.dashboard.tile.statistics")));
    tile
}

pub fn severity_status(s: Severity) -> TileStatusOutput {
    match s {
        Severity::High => TileStatusOutput::Bad,
        Severity::Medium => TileStatusOutput::Watch,
        Severity::Low => TileStatusOutput::Info,
    }
}

pub fn is_off(value: Option<&str>) -> bool {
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

pub fn signal_status(s: SignalStatus) -> TileStatusOutput {
    match s {
        SignalStatus::Bad => TileStatusOutput::Bad,
        SignalStatus::Watch => TileStatusOutput::Watch,
        SignalStatus::Good => TileStatusOutput::Good,
        SignalStatus::Info => TileStatusOutput::Info,
    }
}
