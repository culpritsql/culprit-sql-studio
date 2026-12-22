//! Select the latest reliable lower bound for index age, including resets of usage counters.
use super::{SAME_TIME, USAGE};
use culprit_model::{
    CounterStartOverride, ResolvedServer, ServerInfo,
    events::{EventAction, EventKind, EventSource, EventTable},
    identity::{BaselinePurpose, BaselineReference, ScanReference},
    period::epoch,
};

pub fn unique_index_age_references(inputs: Vec<ScanReference>) -> Vec<BaselineReference> {
    let mut references = Vec::new();
    for scan in inputs {
        let reference =
            BaselineReference { purpose: BaselinePurpose::IndexAge, scan, measurement: None, redaction_stamps: None };
        if !references.contains(&reference) {
            references.push(reference);
        }
    }
    references
}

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

/// Bound the number of saved reports read to establish an observed usage period.
const USAGE_SCANS: usize = 10;

fn uses_observed_counters(server: ResolvedServer<'_>) -> bool {
    server.server_policy().is_ok_and(|policy| {
        matches!(server.engine().spec().counter_start_override(policy), Some(CounterStartOverride::ObservedOnly(_)))
    })
}

/// Walk the same database's scans newest first. A missing or unqualified observation
/// is a gap: an earlier counter source cannot establish continuity across it.
pub fn observed_counter_start(
    current: ResolvedServer<'_>,
    taken_at: &str,
    prior: impl Iterator<Item = Option<(ScanReference, ServerInfo)>>,
    inputs: &mut Vec<ScanReference>,
) -> Option<String> {
    if !uses_observed_counters(current) {
        return None;
    }
    let mut before = epoch(taken_at)?;
    let mut since = taken_at.to_owned();
    for observation in prior.take(USAGE_SCANS) {
        let Some((scan, server)) = observation else { break };
        let Some(at) = epoch(&scan.taken_at).filter(|at| *at < before) else { break };
        let Ok(resolved) = ResolvedServer::open(&server, current.engine()) else { break };
        if !uses_observed_counters(resolved) {
            // A recorded change of source explains why the observed period stops here.
            inputs.push(scan);
            break;
        }
        since.clone_from(&scan.taken_at);
        inputs.push(scan);
        before = at;
    }
    Some(since)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The database dates a table's last change. A change after the first scan can't be an index it saw no index for.
    #[test]
    fn a_table_change_dates_an_index_only_up_to_the_first_scan() {
        let table = EventTable::new("app", "orders");
        let dated = |after_first_scan: f64| {
            let change = Evidence {
                kind: EventKind::Table,
                source: EventSource::Database,
                action: Some(EventAction::Changed),
                table: Some(&table),
                object: None,
                at: "2026-10-01T00:00:00Z",
                start: 1_000.0 + after_first_scan,
            };
            latest_creation(("app", "orders"), "ix_customer", &[change], Some(1_000.0)).is_some()
        };
        assert!(dated(SAME_TIME) && dated(-60.0));
        assert!(!dated(120.1));
    }
}
