//! Select the latest reliable lower bound for index age, including resets of usage counters.
use crate::views::history_diff::{SAME_TIME, USAGE};
use culprit_model::{
    events::{EventAction, EventKind, EventSource, EventTable},
    period::epoch,
};

pub struct Evidence<'a> {
    pub kind: EventKind,
    pub source: EventSource,
    pub action: Option<EventAction>,
    pub table: Option<&'a EventTable>,
    pub object: Option<&'a str>,
    pub at: &'a str,
    pub start: f64,
}

impl Evidence<'_> {
    fn applies_to(&self, (schema, name): (&str, &str)) -> bool {
        match self.table {
            Some(table) => table.matches(schema, name),
            None => self.is_usage_reset(),
        }
    }

    pub fn is_usage_reset(&self) -> bool {
        self.kind == EventKind::StatsReset && self.object == Some(USAGE)
    }
}

/// A creation is no earlier than the counters that observed it.
pub struct IndexDates {
    pub created_at_latest: Option<String>,
    pub counters_since: Option<String>,
}

pub fn index_dates(
    table: (&str, &str),
    name: &str,
    events: &[Evidence<'_>],
    first_scan: Option<f64>,
    collected: Option<String>,
    observed_since: Option<&str>,
) -> IndexDates {
    let source = later(latest_usage_reset(table, events), collected.as_deref());
    let counters_since = later(source, observed_since);
    let created_at_latest = later(latest_creation(table, name, events, first_scan), counters_since.as_deref());
    IndexDates { created_at_latest, counters_since }
}

fn later(a: Option<String>, b: Option<&str>) -> Option<String> {
    match (a, b) {
        (Some(a), Some(b)) => Some(if epoch(&a).unwrap_or(0.0) >= epoch(b).unwrap_or(0.0) { a } else { b.to_owned() }),
        (a, b) => a.or_else(|| b.map(str::to_owned)),
    }
}

/// The latest reset affecting either this table or its whole database.
pub fn latest_usage_reset(table: (&str, &str), events: &[Evidence<'_>]) -> Option<String> {
    events
        .iter()
        .filter(|e| e.is_usage_reset() && e.applies_to(table))
        .max_by(|a, b| epoch(a.at).unwrap_or(0.0).total_cmp(&epoch(b.at).unwrap_or(0.0)))
        .map(|e| e.at.to_owned())
}

/// The latest an index may have been created, when something says it may be new: a scan saw its table without it, or
/// saw the table appear, or the database dated a change to its table before Culprit's first scan (SQL Server and MySQL
/// move a table's date when one of its indexes is created). A table change dated after the first scan isn't one: the
/// scans would have seen a new index appear.
pub fn latest_creation(
    table: (&str, &str),
    name: &str,
    events: &[Evidence<'_>],
    first_scan: Option<f64>,
) -> Option<String> {
    events
        .iter()
        .filter(|e| e.applies_to(table))
        .filter(|e| match (e.kind, e.action) {
            // Its usage counters started over: what they say covers only the time since, as for a new index.
            (EventKind::StatsReset, _) => e.is_usage_reset(),
            (EventKind::Index, Some(EventAction::Created)) => e.object.is_some_and(|o| o.eq_ignore_ascii_case(name)),
            // Table events also carry named objects such as a newly added foreign key.
            (EventKind::Table, _) if e.object.is_some() => false,
            (EventKind::Table, Some(EventAction::Created)) => true,
            (EventKind::Table, _) => {
                e.source == EventSource::Database && first_scan.is_none_or(|f| e.start <= f + SAME_TIME)
            }
            _ => false,
        })
        .max_by(|a, b| epoch(a.at).unwrap_or(0.0).total_cmp(&epoch(b.at).unwrap_or(0.0)))
        .map(|e| e.at.to_owned())
}
