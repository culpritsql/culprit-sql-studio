//! An engine that exists only here says which database a session works for, and when it worked last.
use super::super::explain;
use crate::views::activity_fixture::{Point, Session, frame, in_transaction, quiet, running, source};
use culprit_check_kit::own_session::{
    OwnSession, RecentClients, RecentPolicy, SessionClient, SessionDatabases, SessionRow, SessionTimes,
};
use culprit_model::{Counter, i18n::Message, message};
use culprit_protocol::{
    activity::NativeSessionDetails,
    own_rows::Lends,
    reports::session_census_report::{
        RecentClientDisposition, RecentClientPopulationCoverage, SessionCensusEntry, SessionCensusField as Field,
        SessionCensusReport, SessionClientDatabase,
    },
};
use std::convert::Infallible;

/// The host's union, if it had only this one engine.
impl Lends<Session> for Session {
    fn lend(&self) -> Option<&Session> {
        Some(self)
    }
}

impl Lends<Infallible> for Session {
    fn lend(&self) -> Option<&Infallible> {
        None
    }
}

fn unsaid() -> Message {
    message!("view.session_census.idle_connection.limit")
}

/// This server opens one transaction for each database and gives it the same name.
impl OwnSession for Session {
    type Recent<'a> = Option<Counter>;

    fn databases(&self) -> SessionDatabases<'_> {
        SessionDatabases { session_name: self.open_transaction(), ..SessionDatabases::default() }
    }

    fn fields(&self, row: &SessionRow<'_>) -> Vec<Field> {
        vec![Field::text("tide", "Tide".into(), row.command.map(str::to_owned))]
    }

    fn client<'a>(&'a self, _: &SessionRow<'a>) -> Option<SessionClient<'a>> {
        let database = SessionClientDatabase::CurrentDefault { name: self.open_transaction()?.into() };
        Some(SessionClient { database, times: SessionTimes::Unavailable, elapsed_ms: None })
    }

    fn limitation(&self) -> Option<Message> {
        self.open_transaction().is_none().then(unsaid)
    }

    fn recent<'a>() -> Option<RecentClients<'a, Self, Self::Recent<'a>>> {
        Some(RecentClients {
            of: |_, row| row.last_request_end_age_ms,
            policy: RecentPolicy {
                window_ms: 1_000,
                reported_label_policy: "none",
                excluded_programs: &[],
                combine: |left, right| (left == right).then_some(left),
                disposition: |age| match age.map(Counter::get) {
                    Some(..1_000) => RecentClientDisposition::Recent,
                    Some(_) => RecentClientDisposition::OutsideWindow,
                    None => RecentClientDisposition::Unknown,
                },
                append_fields: |_, _| {},
            },
        })
    }
}

fn worked(ago_ms: u64, mut point: Point) -> Point {
    point.session_context.as_mut().unwrap().last_request_end_age_ms = Some(Counter::new(ago_ms));
    point
}

fn rows() -> [Point; 3] {
    let north = |point| in_transaction(point, "north");
    [worked(500, north(quiet("1"))), worked(5_000, north(running("2"))), quiet("3")]
}

fn census<Own: OwnSession>(rows: &[Point]) -> SessionCensusReport
where
    Session: Lends<Own>,
{
    explain::<Own, _, _, _>(&frame(&source(rows.len()), rows, true)).unwrap()
}

#[test]
fn the_engine_names_the_database_of_a_session_and_its_own_field_comes_last() {
    let mut rows = rows();
    rows[0].command = Some("ebb".into());
    let report = census::<Session>(&rows);
    let told = |entry: &SessionCensusEntry| {
        let named = entry.fields.iter().find(|field| field.key == "session_database_name").unwrap().value.clone();
        let own = entry.fields.last().unwrap();
        assert_eq!(own.key, "tide");
        (named, own.value.clone())
    };
    let north = Some("north".to_owned());
    let expected = [(north.clone(), Some("ebb".to_owned())), (north, None), (None, None)];
    assert_eq!(report.entries.iter().map(told).collect::<Vec<_>>(), expected);
}

#[test]
fn clients_are_grouped_by_the_database_and_the_time_that_the_engine_names() {
    let report = census::<Session>(&rows());
    let groups = &report.client_groups;
    assert_eq!((groups.available_groups, groups.grouped_sessions, groups.ungrouped_sessions), (1, 2, 1));
    assert_eq!(groups.entries[0].key.database.name(), Some("north"));
    let recent = &report.recent_clients;
    assert_eq!((recent.window_ms, recent.groups.grouped_sessions), (1_000, 1));
    assert_eq!((recent.outside_window_sessions, recent.unknown_sessions), (1, 1));
}

#[test]
fn one_session_that_cant_tell_something_speaks_for_the_census() {
    let said = |rows: &[Point]| {
        let limitations = census::<Session>(rows).limitations;
        limitations.iter().filter(|said| **said == unsaid().render()).count()
    };
    assert_eq!(said(&[quiet("1"), quiet("2")]), 1);
    assert_eq!(said(&[in_transaction(quiet("1"), "north"), quiet("2")]), 1);
    assert_eq!(said(&[in_transaction(quiet("1"), "north")]), 0);
}

#[test]
fn the_sessions_of_an_engine_that_says_nothing_of_its_own_are_counted() {
    let report = census::<Infallible>(&rows());
    assert_eq!((report.observed_sessions, report.observed_requests), (3, 1));
    assert_eq!((report.client_groups.grouped_sessions, report.client_groups.ungrouped_sessions), (0, 3));
    assert_eq!(report.recent_clients.coverage, RecentClientPopulationCoverage::NativeRecencyUnavailable);
    assert!(!report.limitations.contains(&unsaid().render()));
    assert!(report.entries.iter().flat_map(|entry| &entry.fields).all(|field| field.key != "tide"));
}
