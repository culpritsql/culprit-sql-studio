//! Portable per-database dashboard composition: fourteen tiles, headline ranking,
//! span formatting, and live-state tile builders.

use culprit_model::{
    Profile, ServerInfo, Severity, format,
    reports::dashboard::{Dashboard, Tile, TileKey, TileStatus},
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

/// Most urgent first when two tiles share a status.
pub const PRIORITY: [TileKey; 14] = [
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

/// Rank the current tiles after assembly, a live refresh or a change to the publishable takeaways.
pub fn summarize(dashboard: &mut Dashboard) {
    let tiles = &dashboard.tiles;
    // Without query statistics, turning them on comes first: only a problem happening right now is more urgent.
    let no_workload = tiles.iter().any(|t| t.key == TileKey::DbTime && t.status == TileStatus::Unavailable);
    let rank = |k: TileKey| match k {
        TileKey::Statistics if no_workload => 1,
        TileKey::Now => 0,
        _ => PRIORITY.iter().position(|p| *p == k).unwrap_or(PRIORITY.len()) + 1,
    };
    let mut attention: Vec<&Tile> =
        tiles.iter().filter(|t| matches!(t.status, TileStatus::Bad | TileStatus::Watch)).collect();
    attention.sort_by(|a, b| b.status.cmp(&a.status).then(rank(a.key).cmp(&rank(b.key))));
    dashboard.attention = attention.iter().map(|t| t.key).collect();
    dashboard.headline = match attention.first() {
        Some(t) => t.takeaway.clone(),
        None => {
            let missing = tiles.iter().filter(|t| t.status == TileStatus::Unavailable).count();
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

/// A tile with nothing to show without query history: `takeaway` says what that leaves out.
pub fn no_workload(key: TileKey, takeaway: String) -> Tile {
    let mut tile = Tile::new(key, TileStatus::Unavailable, takeaway);
    tile.detail = Some(t!("view.dashboard.no_workload.detail", statistics = t!("core.dashboard.tile.statistics")));
    tile
}

pub fn severity_status(s: Severity) -> TileStatus {
    match s {
        Severity::High => TileStatus::Bad,
        Severity::Medium => TileStatus::Watch,
        Severity::Low => TileStatus::Info,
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

pub fn signal_status(s: SignalStatus) -> TileStatus {
    match s {
        SignalStatus::Bad => TileStatus::Bad,
        SignalStatus::Watch => TileStatus::Watch,
        SignalStatus::Good => TileStatus::Good,
        SignalStatus::Info => TileStatus::Info,
    }
}
