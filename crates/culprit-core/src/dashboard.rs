//! The per-database dashboard: one database at a glance. Each tile leads with one plain sentence, carries the few numbers
//! behind it and names where to look next. Built from a report (plus, optionally, one live read), so the app, the CLI
//! and the MCP server say the same thing.

use culprit_checks::views::dashboard::{MetricDefinition, TileMetricOutput};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_model::{EngineId, Environment};

/// One database at a glance.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct Dashboard {
    pub connection: String,
    pub engine: EngineId,
    /// "PostgreSQL 15.17", "MariaDB 11.8.9".
    pub product: String,
    pub database: String,
    pub environment: Environment,
    /// The scan the tiles read.
    pub report_id: String,
    pub taken_at: String,
    /// What the workload numbers cover, e.g. "Query Store, the last 7 days".
    pub coverage: Option<String>,
    /// One sentence for the whole database: what to look at first, or that nothing needs a look.
    pub headline: String,
    /// Tiles that need a look, most urgent first.
    pub attention: Vec<TileKey>,
    pub tiles: Vec<Tile>,
}

impl Dashboard {
    pub fn tile(&self, key: TileKey) -> Option<&Tile> {
        self.tiles.iter().find(|t| t.key == key)
    }
}

/// A live refresh of an existing dashboard. The scan's identity, window and other tiles stay together.
#[derive(Serialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct DashboardLive {
    pub dashboard: Dashboard,
    pub live: Option<crate::LiveState>,
    pub error: Option<culprit_model::error::Error>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum TileKey {
    /// Database time across the window, its trend and the plan changes in it.
    DbTime,
    /// Findings by severity and the three that matter most.
    Findings,
    /// The heaviest queries and their share of database time.
    TopQueries,
    /// What the database waits on.
    Waits,
    /// Sessions right now: running, blocked, idle in a transaction.
    Now,
    /// Pressure signals: compiles, memory, cache, connections, the oldest open transaction.
    Health,
    /// Deadlocks in the last day.
    Deadlocks,
    /// The index advisor: indexes to add and to clean up.
    Indexes,
    /// What the captured plans have wrong with them.
    Plans,
    /// Where query statistics come from and how much they cover.
    Statistics,
    /// How fast storage answers: average read latency of data files, write latency of the log.
    Storage,
    /// New connections per second, and how many of the allowed are in use.
    Connections,
    /// How far replicas and replication slots are behind.
    Replication,
    /// Statements whose runs fail or are cancelled.
    Failures,
}

impl TileKey {
    /// The tile's title, in the current language.
    pub fn label(self) -> String {
        match self {
            TileKey::DbTime => culprit_model::t!("core.dashboard.tile.db_time"),
            TileKey::Findings => culprit_model::t!("core.dashboard.tile.findings"),
            TileKey::TopQueries => culprit_model::t!("core.dashboard.tile.top_queries"),
            TileKey::Waits => culprit_model::t!("core.dashboard.tile.waits"),
            TileKey::Now => culprit_model::t!("core.dashboard.tile.now"),
            TileKey::Health => culprit_model::t!("core.dashboard.tile.health"),
            TileKey::Deadlocks => culprit_model::t!("core.dashboard.tile.deadlocks"),
            TileKey::Indexes => culprit_model::t!("core.dashboard.tile.indexes"),
            TileKey::Plans => culprit_model::t!("core.dashboard.tile.plans"),
            TileKey::Statistics => culprit_model::t!("core.dashboard.tile.statistics"),
            TileKey::Storage => culprit_model::t!("core.dashboard.tile.storage"),
            TileKey::Connections => culprit_model::t!("core.dashboard.tile.connections"),
            TileKey::Replication => culprit_model::t!("core.dashboard.tile.replication"),
            TileKey::Failures => culprit_model::t!("core.dashboard.tile.failures"),
        }
    }
}

/// How a tile reads at a glance. `Unavailable` means this engine, login or scan can't show it; the tile says why.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum TileStatus {
    Good,
    Info,
    Unavailable,
    Watch,
    Bad,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct Tile {
    pub key: TileKey,
    pub title: String,
    pub status: TileStatus,
    /// One plain sentence: the first thing to read.
    pub takeaway: String,
    /// A second line: what the numbers cover, or what would tell more.
    pub detail: Option<String>,
    pub metrics: Vec<TileMetric>,
    /// The rows behind the takeaway, biggest first.
    pub items: Vec<TileItem>,
    /// Copy-ready SQL that unlocks this tile. Culprit never runs it.
    #[ts(as = "Option<String>")]
    pub fix_sql: Option<culprit_model::SuggestedSql>,
    /// Where an agent looks next, e.g. `culprit top <connection>`.
    pub next: Option<String>,
}

/// The next operation supported by the admitted profile and the tile's evidence.
pub enum TileAction<'a> {
    Compare,
    Findings,
    TopQueries,
    Waits,
    Blocking,
    Live,
    Deadlocks,
    IndexAdvice,
    Plan(&'a str),
    Statistics,
    ConfigureQueryLog,
}

impl Tile {
    pub fn next_action(&self, profile: &culprit_model::Profile) -> Option<TileAction<'_>> {
        let abilities = profile.abilities();
        if self.key == TileKey::Deadlocks && !abilities.deadlocks {
            return None;
        }
        let action = match self.key {
            TileKey::Findings | TileKey::Failures => TileAction::Findings,
            TileKey::TopQueries => TileAction::TopQueries,
            TileKey::Indexes => TileAction::IndexAdvice,
            TileKey::Plans => TileAction::Plan(self.items.first()?.query_id.as_deref()?),
            TileKey::Statistics if !abilities.sessions && self.status == TileStatus::Unavailable => {
                TileAction::ConfigureQueryLog
            }
            _ if !abilities.sessions => return None,
            TileKey::DbTime => TileAction::Compare,
            TileKey::Waits | TileKey::Health | TileKey::Storage | TileKey::Connections | TileKey::Replication => {
                TileAction::Waits
            }
            TileKey::Now
                if self.status == TileStatus::Bad
                    || self.metric("blocked").and_then(|metric| metric.value).is_some_and(|blocked| blocked > 0.0) =>
            {
                TileAction::Blocking
            }
            TileKey::Now => TileAction::Live,
            TileKey::Deadlocks => TileAction::Deadlocks,
            TileKey::Statistics => TileAction::Statistics,
        };
        Some(action)
    }

    pub fn new(key: TileKey, status: TileStatus, takeaway: impl Into<String>) -> Tile {
        Tile {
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

    pub fn metric(&self, key: &str) -> Option<&TileMetric> {
        self.metrics.iter().find(|m| m.key == key)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct TileMetric {
    /// Stable key, e.g. `per-day`, `blocked`, `high`.
    pub key: String,
    pub label: String,
    pub value: Option<f64>,
    /// The value as a person reads it: "4 h 12 min", "71%".
    pub text: String,
    /// Only a live producer can supply these instructions. Decoded strings, even if a document
    /// claims a definition, carry no authority to name or format public measurements.
    #[serde(skip)]
    #[ts(skip)]
    pub(crate) definition: Option<MetricDefinition>,
}

impl TileMetric {
    pub fn new(key: &str, label: &str, value: Option<f64>, text: impl Into<String>) -> TileMetric {
        TileMetric { key: key.into(), label: label.into(), value, text: text.into(), definition: None }
    }

    /// Rebuild all text from the producer's definition. The label and text on the wire are
    /// intended for local display only, including those from an older version of Culprit.
    pub fn public_measurement(&self) -> Option<Self> {
        Some(self.definition?.render(self.value).into())
    }
}

impl From<TileMetricOutput> for TileMetric {
    fn from(output: TileMetricOutput) -> Self {
        Self {
            key: output.key,
            label: output.label,
            value: output.value,
            text: output.text,
            definition: output.definition,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum ItemKind {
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

/// One row behind a tile. `id` is what the item is (a query id, a finding id, a wait category, a rule id…); `query_id`
/// and `finding_id` say where it leads.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct TileItem {
    pub kind: ItemKind,
    pub id: String,
    pub label: String,
    /// "41%", "12 min", "4 plans".
    pub value: Option<String>,
    /// 0–1, for a bar.
    pub share: Option<f64>,
    pub status: Option<TileStatus>,
    pub query_id: Option<String>,
    pub finding_id: Option<String>,
    /// When it happened (RFC 3339), for plan changes and deadlocks.
    pub at: Option<String>,
}

impl TileItem {
    pub fn new(kind: ItemKind, id: impl Into<String>, label: impl Into<String>) -> TileItem {
        TileItem {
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

#[cfg(test)]
mod tests {
    use super::{Tile, TileKey, TileStatus};

    // Each tile's title, word for word: it comes from locales/en.json.
    #[test]
    fn tiles_are_titled_in_english() {
        let keys = [
            TileKey::DbTime,
            TileKey::Findings,
            TileKey::TopQueries,
            TileKey::Waits,
            TileKey::Now,
            TileKey::Health,
            TileKey::Deadlocks,
            TileKey::Indexes,
            TileKey::Plans,
            TileKey::Statistics,
            TileKey::Storage,
            TileKey::Connections,
            TileKey::Replication,
            TileKey::Failures,
        ];
        assert_eq!(
            keys.map(|k| Tile::new(k, TileStatus::Good, "").title),
            [
                "Database time",
                "Findings",
                "Top queries",
                "Where time goes",
                "Right now",
                "Health",
                "Deadlocks",
                "Indexes",
                "Plans",
                "Query statistics",
                "Storage",
                "Connections",
                "Replication",
                "Failing queries",
            ]
        );
    }
}
