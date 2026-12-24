//! The per-database dashboard: one database at a glance. Each tile leads with one plain sentence, carries the few numbers
//! behind it and names where to look next. Built from a report (plus, optionally, one live read), so the app, the CLI
//! and the MCP server say the same thing.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    EngineId, Environment, GrammarProfile, format,
    i18n::{self, CatalogKey, LanguageContext, MessageValue, Recording, ReportText},
    redact::shown_argument,
    t,
};

/// How a text of a tile was written, so that a shared copy can write it again without a customer's value. Only a live
/// producer supplies one, as with a [`MetricDefinition`].
#[derive(Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
enum Recipe {
    #[default]
    Unknown,
    Written(MessageValue),
    /// A name on its own, with what it names. No recipe stands behind it.
    Named(&'static str, String),
}

impl Recipe {
    fn of(text: &str, recorded: &str, recording: &Recording) -> Self {
        let recorded = recorded.trim_end_matches('.');
        let recipe = Self::readings(text).into_iter().find_map(|text| recording.value(recorded, &text));
        recipe.filter(|recipe| !matches!(recipe, MessageValue::Text(_))).map_or(Self::Unknown, Self::Written)
    }

    /// A tile makes a sentence of some titles and takes the second of two periods away, which no recipe knows.
    fn readings(text: &str) -> [String; 3] {
        [text.to_owned(), text.strip_suffix('.').unwrap_or(text).to_owned(), format!("{text}.")]
    }

    fn keep(&mut self, text: Option<&str>, recorded: Option<&str>, recording: &Recording) {
        if let (Some(text), Some(recorded)) = (text, recorded)
            && let written @ Self::Written(_) = Self::of(text, recorded, recording)
        {
            *self = written;
        }
    }

    /// The text without a customer's value, or nothing when it isn't what the recipe wrote.
    fn shared(
        &self,
        text: &str,
        grammar: &GrammarProfile,
        known_error: &dyn Fn(&str) -> Option<String>,
    ) -> Option<String> {
        if text.is_empty() {
            return Some(String::new());
        }
        let recipe = match self {
            Self::Unknown => return None,
            Self::Written(recipe) => recipe,
            Self::Named(role, name) => return shown_argument(role, name, grammar).filter(|_| text == name),
        };
        let written = Self::readings(text).into_iter().position(|text| recipe.matches_rendering(&text))?;
        let shown = recipe.shared_naming(grammar, known_error)?.render_text();
        Some(if written == 0 { shown } else { format!("{}.", shown.trim_end_matches('.')) })
    }
}

/// One database at a glance.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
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
    #[ts(as = "Option<String>")]
    pub coverage: Option<ReportText>,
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

    /// Word a dashboard twice, the second time to learn how its texts were written.
    pub fn worded(word: impl Fn() -> Self) -> Self {
        let mut dashboard = word();
        let (recorded, recording) = i18n::record(word);
        for (text, recorded) in dashboard.coverage.iter_mut().zip(&recorded.coverage) {
            text.keep(recorded, &recording);
        }
        for (tile, recorded) in dashboard.tiles.iter_mut().zip(&recorded.tiles) {
            tile.keep_recipes(recorded, &recording);
        }
        dashboard
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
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
            TileKey::DbTime => crate::t!("core.dashboard.tile.db_time"),
            TileKey::Findings => crate::t!("core.dashboard.tile.findings"),
            TileKey::TopQueries => crate::t!("core.dashboard.tile.top_queries"),
            TileKey::Waits => crate::t!("core.dashboard.tile.waits"),
            TileKey::Now => crate::t!("core.dashboard.tile.now"),
            TileKey::Health => crate::t!("core.dashboard.tile.health"),
            TileKey::Deadlocks => crate::t!("core.dashboard.tile.deadlocks"),
            TileKey::Indexes => crate::t!("core.dashboard.tile.indexes"),
            TileKey::Plans => crate::t!("core.dashboard.tile.plans"),
            TileKey::Statistics => crate::t!("core.dashboard.tile.statistics"),
            TileKey::Storage => crate::t!("core.dashboard.tile.storage"),
            TileKey::Connections => crate::t!("core.dashboard.tile.connections"),
            TileKey::Replication => crate::t!("core.dashboard.tile.replication"),
            TileKey::Failures => crate::t!("core.dashboard.tile.failures"),
        }
    }
}

/// How a tile reads at a glance. `Unavailable` means this engine, login or scan can't show it; the tile says why.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum TileStatus {
    Good,
    Info,
    Unavailable,
    Watch,
    Bad,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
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
    pub fix_sql: Option<crate::SuggestedSql>,
    /// Where an agent looks next, e.g. `culprit top <connection>`.
    pub next: Option<String>,
    /// How far every row's counters reach, when they all reach as far: said once for the tile instead of on each row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub scope: Option<crate::MeasurementScope>,
    /// How the title, the takeaway and the detail were written.
    #[serde(skip)]
    #[ts(skip)]
    recipes: [Recipe; 3],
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
    pub fn next_action(&self, profile: &crate::Profile) -> Option<TileAction<'_>> {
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
            scope: None,
            recipes: Default::default(),
        }
    }

    /// As [`Dashboard::worded`], for a tile that a live read replaces.
    pub fn worded(word: impl Fn() -> Self) -> Self {
        let mut tile = word();
        let (recorded, recording) = i18n::record(word);
        tile.keep_recipes(&recorded, &recording);
        tile
    }

    fn keep_recipes(&mut self, recorded: &Self, recording: &Recording) {
        let [title, takeaway, detail] = &mut self.recipes;
        title.keep(Some(&self.title), Some(&recorded.title), recording);
        takeaway.keep(Some(&self.takeaway), Some(&recorded.takeaway), recording);
        detail.keep(self.detail.as_deref(), recorded.detail.as_deref(), recording);
        for (item, recorded) in self.items.iter_mut().zip(&recorded.items) {
            let [label, value] = &mut item.recipes;
            label.keep(Some(&item.label), Some(&recorded.label), recording);
            value.keep(item.value.as_deref(), recorded.value.as_deref(), recording);
        }
    }

    /// The title, the takeaway and the detail without a customer's value. One that nothing vouches for is missing.
    /// `known_error` names an error that the engine documents, as [`crate::i18n::Message::shared_naming`].
    pub fn shared_words(
        &self,
        grammar: &GrammarProfile,
        known_error: &dyn Fn(&str) -> Option<String>,
    ) -> [Option<String>; 3] {
        let [title, takeaway, detail] = &self.recipes;
        [
            title.shared(&self.title, grammar, known_error),
            takeaway.shared(&self.takeaway, grammar, known_error),
            self.detail.as_deref().and_then(|text| detail.shared(text, grammar, known_error)),
        ]
    }

    pub fn metric(&self, key: &str) -> Option<&TileMetric> {
        self.metrics.iter().find(|m| m.key == key)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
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
    definition: Option<MetricDefinition>,
}

impl TileMetric {
    pub fn new(key: &str, label: &str, value: Option<f64>, text: impl Into<String>) -> TileMetric {
        TileMetric { key: key.into(), label: label.into(), value, text: text.into(), definition: None }
    }

    /// The same catalog and formatter produce the local and the public measurement.
    pub fn measured(key: &'static str, label: CatalogKey<'static>, value: Option<f64>, format: MetricFormat) -> Self {
        MetricDefinition { key, label, format }.render(value)
    }

    /// Rebuild all text from the producer's definition. The label and text on the wire are
    /// for local display only.
    pub fn public_measurement(&self) -> Option<Self> {
        Some(self.definition?.render(self.value))
    }
}

/// A producer's rendering instructions. No display strings are copied into this definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
struct MetricDefinition {
    key: &'static str,
    label: CatalogKey<'static>,
    format: MetricFormat,
}

impl MetricDefinition {
    fn render(self, value: Option<f64>) -> TileMetric {
        let value = match self.format {
            MetricFormat::AtLeast(_) => None,
            _ => value.filter(|v| v.is_finite()),
        };
        let language = LanguageContext::current();
        TileMetric {
            key: self.key.into(),
            label: language.t(self.label, &[]),
            value,
            text: self.format.render(value, &language),
            definition: Some(self),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum MetricFormat {
    Integer,
    IntegerOr(CatalogKey<'static>),
    /// An incomplete live read provides a lower bound, never an exact count.
    AtLeast(usize),
    Count,
    Duration,
    Percent,
    StorageLatency,
    Bytes,
    Hours,
}

impl MetricFormat {
    fn render(self, value: Option<f64>, language: &LanguageContext) -> String {
        match (self, value) {
            (Self::AtLeast(count), _) => t!("view.dashboard.now.at_least", count = format::digits(count.to_string())),
            (Self::Integer | Self::IntegerOr(_), Some(v)) => v.to_string(),
            (Self::Count, Some(v)) => format::count(v),
            (Self::Duration, Some(v)) => format::duration(v),
            (Self::Percent, Some(v)) => format::percent(v),
            (Self::StorageLatency, Some(v)) => format::storage_latency(v),
            (Self::Bytes, Some(v)) => format::bytes(v),
            (Self::Hours, Some(v)) => span(v),
            (Self::IntegerOr(label), None) => language.t(label, &[]),
            (_, None) => t!("view.dashboard.unavailable"),
        }
    }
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
        Span::Days(n) => t!("view.dashboard.last.days", n = n, count = format::digits(n.to_string())),
        Span::Hours(n) => t!("view.dashboard.last.hours", n = n, count = format::digits(n.to_string())),
        Span::Minutes(n) => t!("view.dashboard.last.minutes", n = n, count = format::digits(n.to_string())),
    }
}

/// "2 days", "7 hours", "1 minute".
pub fn span(hours: f64) -> String {
    match span_of(hours) {
        Span::Days(n) => t!("view.dashboard.span.days", n = n, count = format::digits(n.to_string())),
        Span::Hours(n) => t!("view.dashboard.span.hours", n = n, count = format::digits(n.to_string())),
        Span::Minutes(n) => t!("view.dashboard.span.minutes", n = n, count = format::digits(n.to_string())),
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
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
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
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
    /// How far this row's counters reach, when the tile's rows reach differently. The label leaves it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub scope: Option<crate::MeasurementScope>,
    /// How the label and the value were written.
    #[serde(skip)]
    #[ts(skip)]
    recipes: [Recipe; 2],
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
            scope: None,
            recipes: Default::default(),
        }
    }

    /// Say what the label names, when it is a name and no sentence. A shared copy then shows it by the rules for an
    /// argument with this role.
    pub fn named(mut self, role: &'static str) -> Self {
        self.recipes[0] = Recipe::Named(role, self.label.clone());
        self
    }

    /// The label and the value without a customer's value, as [`Tile::shared_words`].
    pub fn shared_words(
        &self,
        grammar: &GrammarProfile,
        known_error: &dyn Fn(&str) -> Option<String>,
    ) -> [Option<String>; 2] {
        let [label, value] = &self.recipes;
        [
            label.shared(&self.label, grammar, known_error),
            self.value.as_deref().and_then(|text| value.shared(text, grammar, known_error)),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::{MetricFormat, Tile, TileKey, TileMetric, TileStatus};

    #[test]
    fn public_measurements_never_upgrade_a_lower_bound_or_publish_a_nonfinite_value() {
        let label = crate::catalog_key!("view.dashboard.now.metric.blocked");
        let mut partial = TileMetric::measured("blocked", label, None, MetricFormat::AtLeast(3));
        partial.value = Some(3.0);
        partial.text = "3".into();
        let published = partial.public_measurement().unwrap();
        assert_eq!(published.value, None);
        assert_eq!(published.text, "at least 3");

        let invalid = TileMetric::measured("blocked", label, Some(f64::INFINITY), MetricFormat::Integer);
        assert_eq!(invalid.value, None);
        assert_eq!(invalid.text, "unavailable");
    }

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
