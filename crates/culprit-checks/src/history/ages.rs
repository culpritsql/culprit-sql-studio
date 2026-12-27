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
        let reference = BaselineReference { purpose: BaselinePurpose::IndexAge, scan, measurement: None };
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

    /// A comparison that can't tell a new index from one that a scan didn't see. Without the list of tables it doesn't
    /// get as far as their indexes.
    pub fn is_index_gap(&self) -> bool {
        use culprit_model::coverage::sources::{INDEXES, TABLES};
        self.kind == EventKind::NotCompared && matches!(self.object, Some(INDEXES | TABLES))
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

/// Up to `unlisted_until` no scan can tell whether an index was there, so every index may be as new as that.
pub fn index_dates(
    table: (&str, &str),
    name: &str,
    events: &[Evidence<'_>],
    first_scan: Option<f64>,
    unlisted_until: Option<&str>,
    collected: Option<String>,
    observed_since: Option<&str>,
) -> IndexDates {
    let source = later(latest_usage_reset(table, events), collected.as_deref());
    let counters_since = later(source, observed_since);
    let created = later(latest_creation(table, name, events, first_scan), unlisted_until);
    let created_at_latest = later(created, counters_since.as_deref());
    IndexDates { created_at_latest, counters_since }
}

/// The later of two times, or the one that is known.
pub fn later(a: Option<String>, b: Option<&str>) -> Option<String> {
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

    fn event<'a>(kind: EventKind, action: Option<EventAction>, object: Option<&'a str>, at: &'a str) -> Evidence<'a> {
        Evidence { kind, source: EventSource::Database, action, table: None, object, at, start: 0.0 }
    }

    /// An index can't be older than the last sign that it, or its table, was made anew.
    #[test]
    fn an_index_is_dated_by_what_happened_to_it_or_its_table() {
        let (orders, invoices) = (EventTable::new("app", "orders"), EventTable::new("app", "invoices"));
        let dated = |kind, action, object, table: Option<&EventTable>, source| {
            let event = Evidence { table, source, ..event(kind, action, object, "2026-10-01T00:00:00Z") };
            latest_creation(("app", "orders"), "ix_customer", &[event], Some(1_000.0)).is_some()
        };
        use EventAction::{Changed, Created};
        let (database, scans) = (EventSource::Database, EventSource::Scans);
        assert!(dated(EventKind::Index, Some(Created), Some("IX_Customer"), Some(&orders), scans));
        assert!(!dated(EventKind::Index, Some(Created), Some("ix_other"), Some(&orders), scans));
        assert!(!dated(EventKind::Index, Some(Changed), Some("ix_customer"), Some(&orders), scans));
        assert!(!dated(EventKind::Index, Some(Created), Some("ix_customer"), Some(&invoices), scans));
        assert!(!dated(EventKind::Index, Some(Created), Some("ix_customer"), None, scans));
        assert!(dated(EventKind::Table, Some(Created), None, Some(&orders), scans));
        assert!(!dated(EventKind::Table, Some(Created), Some("fk_customer"), Some(&orders), scans), "a key was added");
        assert!(dated(EventKind::Table, Some(Changed), None, Some(&orders), database));
        assert!(!dated(EventKind::Table, Some(Changed), None, Some(&orders), scans));
        assert!(dated(EventKind::StatsReset, None, Some(USAGE), None, scans), "the whole database started over");
        assert!(!dated(EventKind::StatsReset, None, Some("statements"), Some(&orders), scans));
        assert!(!dated(EventKind::Setting, None, Some(USAGE), Some(&orders), scans));
    }

    #[test]
    fn the_latest_reset_of_usage_counters_wins() {
        let reset = |object, at| event(EventKind::StatsReset, None, Some(object), at);
        let events = [
            reset(USAGE, "2026-10-03T00:00:00Z"),
            reset(USAGE, "2026-10-01T00:00:00Z"),
            reset("statements", "2026-10-05T00:00:00Z"),
            Evidence { kind: EventKind::Index, ..reset(USAGE, "2026-10-06T00:00:00Z") },
        ];
        assert_eq!(latest_usage_reset(("app", "orders"), &events).as_deref(), Some("2026-10-03T00:00:00Z"));
        assert_eq!(latest_usage_reset(("app", "orders"), &events[2..]), None);
    }

    #[test]
    fn an_index_is_no_older_than_its_counters() {
        let dates = |collected: Option<&str>, observed: Option<&str>| {
            let reset = [event(EventKind::StatsReset, None, Some(USAGE), "2026-10-03T00:00:00Z")];
            let dates = index_dates(("app", "orders"), "ix", &reset, None, None, collected.map(Into::into), observed);
            assert_eq!(dates.created_at_latest, dates.counters_since);
            dates.counters_since.unwrap()
        };
        assert_eq!(dates(None, None), "2026-10-03T00:00:00Z");
        assert_eq!(dates(Some("2026-10-02T00:00:00Z"), None), "2026-10-03T00:00:00Z");
        assert_eq!(dates(Some("2026-10-04T00:00:00Z"), None), "2026-10-04T00:00:00Z");
        assert_eq!(dates(Some("2026-10-04T00:00:00Z"), Some("2026-10-05T00:00:00Z")), "2026-10-05T00:00:00Z");
    }

    /// The counters are as old as they were. Only the index may be newer than they are.
    #[test]
    fn an_index_may_be_as_new_as_the_last_time_without_a_list() {
        let dates = |unlisted_until| {
            let counters = Some("2026-10-02T00:00:00Z".to_owned());
            let dates = index_dates(("app", "orders"), "ix", &[], None, unlisted_until, counters, None);
            assert_eq!(dates.counters_since.as_deref(), Some("2026-10-02T00:00:00Z"));
            dates.created_at_latest.unwrap()
        };
        assert_eq!(dates(Some("2026-10-05T00:00:00Z")), "2026-10-05T00:00:00Z");
        assert_eq!(dates(Some("2026-10-01T00:00:00Z")), "2026-10-02T00:00:00Z");
    }

    /// An engine that shows its counters only from the first time Culprit looked.
    #[test]
    fn a_period_that_culprit_watched_ends_at_the_first_gap() {
        use culprit_check_kit::test_support::{ScanFixture, profile::PROFILE};
        use culprit_model::{Profile, Roster, profile::ReportingProfile};
        static OBSERVED: Profile = Profile {
            reporting: &ReportingProfile {
                counter_start_override: |policy| {
                    (policy.version != "1.0").then_some(CounterStartOverride::ObservedOnly(
                        culprit_model::catalog_key!("core.engines.refusal.cant"),
                    ))
                },
                ..*PROFILE.reporting
            },
            ..PROFILE
        };
        let roster = Roster::new([&OBSERVED], &[]).unwrap();
        let engine = roster.require(OBSERVED.id).unwrap();
        let server = |version: &str| {
            let fixture = ScanFixture::of(&OBSERVED).with(|fields| fields.server.version = version.into()).admit();
            fixture.base().fields().server.clone()
        };
        let watched = |scans: &[Option<(&str, &str)>]| {
            let current = server("20.0");
            let current = ResolvedServer::open(&current, engine).unwrap();
            let prior = scans.iter().map(|scan| scan.map(|(at, version)| (ScanReference::dated(at), server(version))));
            let mut inputs = Vec::new();
            let since = observed_counter_start(current, "2026-10-10T00:00:00Z", prior, &mut inputs);
            (since.unwrap()[8..10].to_owned(), inputs.len())
        };
        let (nine, eight, seven) =
            (("2026-10-09T00:00:00Z", "20.0"), ("2026-10-08T00:00:00Z", "20.0"), ("2026-10-07T00:00:00Z", "20.0"));
        assert_eq!(watched(&[]), ("10".into(), 0));
        assert_eq!(watched(&[Some(nine), Some(eight), Some(seven)]), ("07".into(), 3));
        assert_eq!(watched(&[Some(nine), None, Some(seven)]), ("09".into(), 1));
        assert_eq!(watched(&[Some(nine), Some(nine)]), ("09".into(), 1), "two scans at one instant");
        assert_eq!(watched(&[Some(nine), Some((eight.0, "1.0")), Some(seven)]), ("09".into(), 2));
        let days: Vec<String> = (0..12).map(|day| format!("2026-09-{:02}T00:00:00Z", 28 - day)).collect();
        let many: Vec<_> = days.iter().map(|day| Some((day.as_str(), "20.0"))).collect();
        assert_eq!(watched(&many), ("19".into(), 10), "ten scans back at most");
        let old = server("1.0");
        let current = ResolvedServer::open(&old, engine).unwrap();
        assert_eq!(observed_counter_start(current, "2026-10-10T00:00:00Z", std::iter::empty(), &mut vec![]), None);
    }
}
