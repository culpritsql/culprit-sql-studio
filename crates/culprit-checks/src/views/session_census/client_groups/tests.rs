//! Which sessions of one client are counted together, and which of them were used lately.
use super::*;
use crate::views::activity_fixture::{Point, Source, frame, quiet, replaced, request, running, source};
use culprit_model::{SourceState, StateSourceCoverage};
use culprit_protocol::{
    ActivityPopulation, SourcePartition, reports::session_census_report::RecentClientPopulationCoverage,
};
use std::cmp::{max, min};

type Reported = SessionClientDatabase;

fn database(name: &str) -> Reported {
    Reported::CurrentSession { native_id: "7".into(), name: Some(name.into()) }
}

/// Each row's client is its host, and its state says how long ago the session was last used.
fn observed(point: &Point) -> Option<ClientObservation<'_, String>> {
    let host = point.client.as_ref().and_then(|client| client.host.clone());
    let key = SessionClientGroupKey {
        database: database(point.database.as_deref()?),
        host,
        application: None,
        library: None,
    };
    let facts = SessionFacts {
        key,
        times: SessionTimes::Unavailable,
        elapsed_ms: point.command.as_deref(),
        logical_reads: None,
        writes: None,
    };
    Some(ClientObservation { facts, recent: Some(point.state.clone()).filter(|state| state != "unread") })
}

const LATELY: RecentPolicy<String> = RecentPolicy {
    window_ms: 1_000,
    reported_label_policy: "none",
    excluded_programs: &[],
    combine: |left, right| (left == right).then_some(left),
    disposition: |state| match state.as_str() {
        "recent" => RecentClientDisposition::Recent,
        "older" => RecentClientDisposition::OutsideWindow,
        "own" => RecentClientDisposition::Excluded,
        _ => RecentClientDisposition::Unknown,
    },
    append_fields: |_, _| {},
};

fn used(state: &str, point: Point) -> Point {
    Point { state: state.into(), ..point }
}

fn reports(source: &Source, rows: &[Point], complete: bool, policy: Option<RecentPolicy<String>>) -> ClientReports {
    explain(&frame(source, rows, complete), observed, policy).unwrap()
}

fn captured(rows: &[Point]) -> SessionCensusClientGroups {
    reports(&source(rows.len()), rows, true, None).captured
}

/// A session counts once for all its requests, unless they contradict each other.
#[test]
fn a_session_joins_its_client_once() {
    let groups = captured(&[running("1"), request("1", "1"), quiet("2")]);
    assert_eq!((groups.available_groups, groups.grouped_sessions, groups.ungrouped_sessions), (1, 2, 0));
    assert_eq!((groups.entries[0].observed_sessions, groups.entries[0].observed_requests), (2, 2));

    let moved = Point { database: Some("archive".into()), ..request("1", "1") };
    let groups = captured(&[running("1"), moved, quiet("2")]);
    assert_eq!((groups.grouped_sessions, groups.ungrouped_sessions), (1, 1));
    let groups = captured(&[replaced(running("1")), quiet("2")]);
    assert_eq!((groups.grouped_sessions, groups.ungrouped_sessions), (1, 1));
}

/// Nothing says which server process answered.
const UNOWNED: SourcePartition = SourcePartition::InstanceLocal { member: None, epoch: None };

#[test]
fn clients_are_grouped_only_in_a_read_that_was_whole() {
    let rows = [running("1"), quiet("2")];
    let grouped = |source: &Source, complete| {
        let groups = reports(source, &rows, complete, None).captured;
        let said = groups.limitations.contains(&t!("view.session_census.groups.limit.unverified"));
        (groups.grouped_sessions, said)
    };
    assert_eq!(grouped(&source(2), true), (2, false));
    assert_eq!(grouped(&source(2), false), (0, true));
    let mut unowned = source(2);
    unowned.partition = UNOWNED;
    assert_eq!(grouped(&unowned, true), (0, true));
}

#[test]
fn a_long_list_of_clients_is_shortened() {
    let rows = |count: usize| -> Vec<Point> {
        let of = |at: usize| Point { database: Some(format!("d{at}")), ..used("recent", quiet(&at.to_string())) };
        (0..count).map(of).collect()
    };
    let shown = |count: usize| {
        let rows = rows(count);
        let both = reports(&source(count), &rows, true, Some(LATELY));
        let told = |groups: &SessionCensusClientGroups| (groups.entries.len(), groups.entries_limited);
        [told(&both.captured), told(&both.recent.groups)]
    };
    const LIMIT: usize = MAX_PRESENTED_CLIENT_GROUPS;
    assert_eq!(shown(LIMIT), [(LIMIT, false); 2]);
    assert_eq!(shown(LIMIT + 1), [(LIMIT, true); 2]);
}

#[test]
fn a_negative_age_is_pointed_out() {
    let limits = |age: &str| {
        let groups = captured(&[Point { command: Some(age.into()), ..quiet("1") }]);
        groups.entries[0].limitations.contains(&t!("view.session_census.groups.limit.elapsed"))
    };
    assert_eq!([limits("-1"), limits("0"), limits("1")], [true, false, false]);
}

/// The engine names the programs, and one that leaves none out says nothing about it.
#[test]
fn the_programs_that_are_left_out_are_named() {
    let said = |excluded_programs| {
        let policy = RecentPolicy { excluded_programs, ..LATELY };
        let recent = reports(&source(1), &[used("recent", quiet("1"))], true, Some(policy)).recent;
        recent.groups.limitations.into_iter().find(|said| said.contains("are left out here"))
    };
    let named = said(&["Spyglass", "Tide Table"]).expect("both are named");
    assert!(named.starts_with("Sessions of Spyglass and Tide Table are left out here"), "{named}");
    assert_eq!(said(&[]), None);
}

/// Every session is used lately, longer ago, not a client's, or unknown.
#[test]
fn recent_clients_are_told_apart_from_the_rest() {
    let rows = [
        used("recent", quiet("1")),
        used("older", quiet("2")),
        used("own", quiet("3")),
        used("odd", quiet("4")),
        used("recent", running("5")),
        used("older", request("5", "1")),
        used("unread", quiet("6")),
    ];
    let recent = reports(&source(rows.len()), &rows, true, Some(LATELY)).recent;
    let counted = (recent.groups.grouped_sessions, recent.outside_window_sessions, recent.excluded_sessions);
    assert_eq!((counted, recent.unknown_sessions), ((1, 1, 1), 3), "one session contradicts itself");
    let without = reports(&source(rows.len()), &rows, true, None).recent;
    assert_eq!((without.groups.grouped_sessions, without.unknown_sessions), (0, 6));
}

#[test]
fn the_list_of_recent_clients_says_how_complete_it_is() {
    use RecentClientPopulationCoverage::{
        CompleteOriginalCensus, NativeRecencyUnavailable, OriginalPopulationSubset, PartialOriginalCensus,
        UnverifiedOriginalCensus,
    };
    let rows = [used("recent", quiet("1"))];
    let told = |source: &Source, rows: &[Point], complete, policy| {
        let recent = reports(source, rows, complete, policy).recent;
        (recent.coverage, recent.source.state)
    };
    let of = |change: fn(&mut Source)| {
        let mut source = source(1);
        change(&mut source);
        told(&source, &rows, true, Some(LATELY)).0
    };
    assert_eq!(told(&source(1), &rows, true, Some(LATELY)), (CompleteOriginalCensus, SourceState::Collected));
    assert_eq!(told(&source(0), &[], true, Some(LATELY)), (CompleteOriginalCensus, SourceState::Empty));
    assert_eq!(told(&source(1), &rows, false, Some(LATELY)), (UnverifiedOriginalCensus, SourceState::Partial));
    assert_eq!(of(|source| source.partition = UNOWNED), UnverifiedOriginalCensus);
    assert_eq!(of(|source| source.snapshot.database_writable = None), UnverifiedOriginalCensus);
    let partial = |source: &mut Source| {
        source.snapshot.coverage = StateSourceCoverage::observed(source.snapshot.coverage.source.clone(), 1, false);
    };
    assert_eq!(of(partial), PartialOriginalCensus);
    let requests = |source: &mut Source| source.snapshot.population = ActivityPopulation::ClientBackends;
    assert_eq!(of(requests), OriginalPopulationSubset);

    let unread = [used("unread", quiet("1"))];
    assert_eq!(told(&source(1), &rows, true, None), (NativeRecencyUnavailable, SourceState::Unavailable));
    assert_eq!(told(&source(1), &unread, true, Some(LATELY)).0, NativeRecencyUnavailable);
    let elsewhere = [Point { database: Some("archive".into()), ..used("recent", quiet("1")) }];
    assert_eq!(told(&source(1), &elsewhere, true, Some(LATELY)).0, OriginalPopulationSubset);
}

/// Complete, and still not zero: nobody knows when some sessions were last used.
#[test]
fn an_unknown_session_keeps_the_list_from_being_complete() {
    let reason = |state: &str| {
        let rows = [used(state, quiet("1")), used("recent", quiet("2"))];
        let recent = reports(&source(2), &rows, true, Some(LATELY)).recent;
        (recent.source.state, recent.source.reason.unwrap().to_string())
    };
    let unknown = t!("view.session_census.recent.coverage.unknown_selection");
    let complete = t!("view.session_census.recent.coverage.complete");
    assert_eq!(reason("older"), (SourceState::Collected, complete));
    assert_eq!(reason("odd"), (SourceState::Partial, unknown));
}

#[test]
fn one_missing_clock_withholds_both_extremes_in_either_session_order() {
    // As text, the later one sorts first.
    let [earliest, latest] = ["2025-01-03T07:00:00Z", "2025-01-03T07:00:00.5Z"].map(|at| UtcInstant::parse(at).ok());
    for values in [[earliest.clone(), latest.clone()], [latest.clone(), earliest.clone()]] {
        assert_eq!(complete_time(values.clone().into_iter(), min), earliest);
        assert_eq!(complete_time(values.into_iter(), max), latest);
    }
    for values in [[earliest, None], [None, latest]] {
        let values = || values.clone().into_iter();
        assert!(complete_time(values(), min).is_none());
        assert!(complete_time(values(), max).is_none());
    }
}
