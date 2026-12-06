//! Timeline event classification, links, and formatting helpers.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::t;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum EventKind {
    /// Someone put it on the timeline (`culprit mark`, the app, a coding agent): a deploy, a migration, a config push.
    Mark,
    /// An index was created, dropped, disabled or redefined.
    Index,
    /// A table was created or dropped, or its columns changed.
    Table,
    /// A procedure, view, function or trigger was created or altered.
    Code,
    /// A server or database setting changed, or the configuration was reloaded.
    Setting,
    /// The server was upgraded or patched.
    Version,
    /// The server restarted: caches start cold and every plan compiles again.
    Restart,
    /// The workload statistics were reset (pg_stat_statements_reset, a performance_schema truncate).
    StatsReset,
    /// Optimizer statistics on a table were updated (ANALYZE, UPDATE STATISTICS, auto-stats), which can change plans.
    Statistics,
    /// The cloud held the server back: CPU or IO credits ran out, or a tier limit was hit.
    Throttle,
    /// One retained native job execution record with a qualified UTC clock, never query causality.
    JobExecution,
    /// Two owner-qualified native observations of replica lag or backlog.
    Replication,
    /// A timestamp reported by an explicitly selected event XML artifact, without native feed/owner authentication.
    NativeEvent,
}

impl EventKind {
    pub fn slug(self) -> &'static str {
        match self {
            EventKind::Mark => "mark",
            EventKind::Index => "index",
            EventKind::Table => "table",
            EventKind::Code => "code",
            EventKind::Setting => "setting",
            EventKind::Version => "version",
            EventKind::Restart => "restart",
            EventKind::StatsReset => "stats-reset",
            EventKind::Statistics => "statistics",
            EventKind::Throttle => "throttle",
            EventKind::JobExecution => "job-execution",
            EventKind::Replication => "replication",
            EventKind::NativeEvent => "native-event",
        }
    }
}

/// Where the event's time comes from, which says how exact it is.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum EventSource {
    /// Someone marked it.
    Mark,
    /// The database recorded when it happened (object alter dates, statistics dates, its start time).
    Database,
    /// Culprit noticed it between two of its scans: it happened after `after` and before `at`.
    Scans,
    /// The cloud provider's metrics (CloudWatch, Azure Monitor).
    Cloud,
    /// The supplied artifact reports this time; its native origin and retention continuity are unverified.
    ImportedArtifact,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum EventAction {
    Created,
    Dropped,
    Changed,
}

/// An event that may explain a query's change, and why.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct EventLink {
    /// The event's id in `Changes::events`.
    pub event: String,
    /// How it relates to this query, without a time: "this query reads public.orders", "it's this query's procedure".
    pub why: String,
    /// Touches this query directly (its table, its procedure) or lines up with what happened to it; otherwise it only
    /// happened around the same time.
    pub strong: bool,
}

/// "14:05 UTC".
pub fn clock(iso: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(iso)
        .map(|t| t!("core.events.clock", time = t.with_timezone(&chrono::Utc).format("%H:%M").to_string()))
        .unwrap_or_else(|_| iso.to_string())
}

/// Table names compare by their last part, case-insensitively: `orders`, `public.orders` and `shop.orders` all match.
pub fn same_table(a: &str, b: &str) -> bool {
    let leaf = |t: &str| t.rsplit('.').next().unwrap_or(t).trim_matches(['"', '`', '[', ']']).to_ascii_lowercase();
    leaf(a) == leaf(b)
}

pub fn leaf(name: &str) -> &str {
    name.rsplit('.').next().unwrap_or(name)
}

pub fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    format!("{}…", text.chars().take(max - 1).collect::<String>())
}
