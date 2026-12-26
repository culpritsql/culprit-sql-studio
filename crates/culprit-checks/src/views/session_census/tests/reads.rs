//! What a census counts in one read of the sessions, and what it says the read left out.
use super::super::{MAX_CENSUS_PRESENTED_ROWS, Participant, client_groups, explain};
use crate::views::activity_fixture::{Point, Source, frame, quiet, request, running, source};
use culprit_model::{Counter, SourceState, coverage::UnreadLockWaits, t};
use culprit_protocol::{ActivityPopulation, CollectionStop, reports::session_census_report::SessionCensusReport};

fn participant(point: &Point) -> Participant<'_, impl Sized> {
    Participant {
        point: point.activity_identity(),
        context: point.session_context.as_deref(),
        scope: point.scope,
        open_transactions: point.open_transactions,
        session_database_id: None,
        session_database_name: None,
        request_database_id: None,
    }
}

fn census_of(source: &Source, rows: &[Point], complete: bool) -> SessionCensusReport {
    let frame = frame(source, rows, complete);
    let clients = client_groups::explain::<_, (), _>(&frame, |_| None, None).unwrap();
    explain(&frame, clients, |point| point.idle, None, |point, reference| participant(point).entry(reference)).unwrap()
}

fn census(rows: &[Point]) -> SessionCensusReport {
    census_of(&source(rows.len()), rows, true)
}

#[test]
fn sessions_and_their_requests_are_counted_apart() {
    let report = census(&[running("1"), request("1", "1"), quiet("2"), running("3")]);
    assert_eq!((report.observed_rows, report.observed_sessions, report.observed_requests), (4, 3, 3));
    assert_eq!(report.observed_active_sessions, 2);
    let elapsed = |report: &SessionCensusReport, at: usize| {
        let fields = &report.entries[at].fields;
        fields.iter().find(|field| field.key == "current_elapsed_ms").unwrap().value.clone()
    };
    assert_eq!(elapsed(&report, 0).as_deref(), Some("5"));
    let leftover = Point { elapsed_ms: Some(Counter::new(5)), ..quiet("2") };
    assert_eq!(elapsed(&census(&[leftover]), 0), None, "a session without a request has no current run");
}

#[test]
fn a_long_census_is_shortened_and_still_counted() {
    const LIMIT: usize = MAX_CENSUS_PRESENTED_ROWS;
    let shown = |count: usize| {
        let report = census(&(0..count).map(|at| quiet(&at.to_string())).collect::<Vec<_>>());
        let said = report.limitations.contains(&t!("view.session_census.limit.presentation"));
        assert_eq!(said, report.entries_limited);
        (report.entries.len(), report.observed_rows as usize, said)
    };
    assert_eq!([shown(LIMIT), shown(LIMIT + 1)], [(LIMIT, LIMIT, false), (LIMIT, LIMIT + 1, true)]);
}

#[test]
fn a_census_says_what_the_read_left_out() {
    let rows = [running("1"), quiet("2")];
    let whole = census(&rows);
    assert!(whole.sources[0].reason.is_none());
    let added = |source: &Source, complete: bool| {
        let report = census_of(source, &rows, complete);
        let new = report.limitations.iter().filter(|said| !whole.limitations.contains(said)).cloned();
        (new.collect::<Vec<_>>(), report.sources[0].reason.is_some())
    };
    let coverage = || t!("view.session_census.limit.coverage");
    assert_eq!(added(&source(2), false), (vec![coverage()], true));
    assert_eq!(added(&source(3), false), (vec![coverage()], true), "a row is missing");

    let mut requests = source(2);
    requests.snapshot.population = ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers;
    assert_eq!(added(&requests, true), (vec![t!("view.session_census.limit.population")], false));
    let mut unsure = source(2);
    unsure.snapshot.coverage.complete_scope = false;
    unsure.snapshot.coverage.state = SourceState::Partial;
    assert_eq!(added(&unsure, true), (vec![coverage()], false));
}

#[test]
fn a_census_says_why_a_read_stopped_and_why_it_does_not_know_when_a_wait_began() {
    let rows = [running("1"), quiet("2")];
    let locks = UnreadLockWaits { possible_locks: 640_000, limit: 350_000 };
    let why = |stopped: Option<CollectionStop>, locks: Option<UnreadLockWaits>| {
        let mut read = source(2);
        read.snapshot.coverage = read.snapshot.coverage.with_unread_lock_waits(locks);
        if stopped.is_some() {
            read.snapshot.coverage.complete_scope = false;
            read.snapshot.coverage.state = SourceState::Partial;
            read.snapshot.coverage.stopped = stopped;
        }
        census_of(&read, &rows, true).sources[0].reason_text().map(str::to_owned)
    };
    let limit = CollectionStop::RowLimit;
    let (stop, start) = (limit.message().render(), locks.message().render());
    assert_eq!(why(None, None), None);
    assert_eq!(why(Some(limit), None).as_ref(), Some(&stop));
    assert_eq!(why(None, Some(locks.clone())).as_ref(), Some(&start));
    let both = why(Some(limit), Some(locks)).unwrap();
    assert!(both.starts_with(&stop) && both.ends_with(&start), "{both}");
}
