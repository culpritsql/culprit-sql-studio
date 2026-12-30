use culprit_check_kit::test_support::{
    ScanFixture, findings,
    profile::{self, PROFILE},
};
use culprit_model::{
    MeasurementScope, NativeIdentity, Profile, SharedResourceIdentity, SharedResourceKind,
    deadlock::{DeadlockFix, DeadlockFixKind, DeadlockFixMessages, classify_in},
    finding::Finding,
    message,
    profile::ReportingProfile,
};

use super::*;

#[test]
fn latest_graph_and_dated_count_follow_known_instants_at_native_precision() {
    let graph = |at: &str| Deadlock::new("source", Some(at.into()), vec![], vec![]);
    let newest = "2026-03-25T10:00:00.000000001Z";
    let report = DeadlockReport {
        scope: Some(MeasurementScope::Database),
        deadlocks: vec![
            graph(newest),
            graph("2026-03-25T10:00:00Z"),
            graph("2026-03-25T11:59:59+02:00"),
            graph("unknown"),
            Deadlock::new("source", None, vec![], vec![]),
        ],
        ..Default::default()
    };
    let observed = cases(Some(&report), None, "2026-03-25T12:00:00Z", &PROFILE);
    let [super::DeadlockCase::Pattern(group)] = observed.as_slice() else { panic!("expected one pattern") };
    assert_eq!(group.latest.at.as_deref(), Some(newest));
    assert_eq!((group.dated, group.undated), (3, 2));
}

#[test]
fn deadlock_group_keys_distinguish_delimiters_and_the_unnamed_group() {
    let graph = |names: &[&str]| {
        let mut graph = Deadlock::new("source", None, vec![], vec![]);
        graph.objects = names.iter().map(|name| (*name).to_owned()).collect();
        graph
    };
    let report = DeadlockReport {
        scope: Some(MeasurementScope::Database),
        deadlocks: vec![
            graph(&["shop.a+shop.b"]),
            graph(&["shop.a", "shop.b"]),
            graph(&[]),
            graph(&["unknown"]),
            graph(&[r"\unknown"]),
            graph(&[r"shop.a\", "shop.b"]),
        ],
        ..Default::default()
    };
    let keys = cases(Some(&report), None, "2026-03-25T12:00:00Z", &PROFILE)
        .into_iter()
        .map(|case| decision(case, "shop").subject_key)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(keys.len(), 6);
    assert!(keys.contains("cycle:unknown"));
    assert!(keys.contains("cycle:shop.a+shop.b"));
}

const LATEST: CatalogKey<'static> = catalog_key!("check.deadlocks.tables.unknown");
static KEEPS_THE_LATEST: Profile =
    Profile { reporting: &ReportingProfile { undated_latest_deadlock: Some(LATEST), ..*PROFILE.reporting }, ..PROFILE };

const AT: Option<&str> = Some("2026-10-11T11:00:00Z");

/// A deadlock of sessions that each ran one of `statements`.
fn graph(at: Option<&str>, statements: &[&str]) -> Deadlock {
    let processes = statements
        .iter()
        .enumerate()
        .map(|(id, text)| DeadlockProcess { id: id.to_string(), statement: Some((*text).into()), ..Default::default() })
        .collect();
    Deadlock::new("fixture", at.map(Into::into), processes, vec![])
}

fn reported_by(profile: &'static Profile, change: impl FnOnce(&mut DeadlockReport)) -> Finding {
    let mut report =
        DeadlockReport { scope: Some(MeasurementScope::Database), since_hours: 24.0, ..Default::default() };
    change(&mut report);
    let scan = ScanFixture::of(profile).with(|fields| fields.deadlocks = Some(report)).admit();
    let Ok([finding]) = <[_; 1]>::try_from(findings(&scan, &DeadlocksDiagnosis)) else { panic!("one group") };
    finding
}

fn reported(graphs: Vec<Deadlock>) -> Finding {
    reported_by(&PROFILE, |report| report.deadlocks = graphs)
}

/// A server's own record says what happened in its databases. A scan of one database can't take it for its own, and nobody
/// takes the deadlocks of one database for those of the server.
#[test]
fn the_deadlocks_of_a_server_are_reported_only_where_the_server_is_judged() {
    let server = SharedResourceIdentity {
        engine: profile::engine().id(),
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("fixture-network"),
        native: NativeIdentity::new("db-host-1"),
    };
    let found = |scope, of_a_server: bool, objects: &[&str]| {
        let mut deadlock = graph(AT, &["a", "b"]);
        deadlock.objects = objects.iter().map(|name| (*name).to_owned()).collect();
        let report = DeadlockReport { scope, deadlocks: vec![deadlock], since_hours: 24.0, ..Default::default() };
        let mut scan = ScanFixture::healthy().with(|fields| fields.deadlocks = Some(report)).admit();
        if of_a_server {
            scan = scan.about_server(server.clone());
        }
        let found = findings(&scan, &DeadlocksDiagnosis);
        found.into_iter().map(|one| (one.subject.kind, one.subject.name)).collect::<Vec<_>>()
    };
    let (of_server, of_database) = (Some(MeasurementScope::Server), Some(MeasurementScope::Database));
    assert_eq!(found(of_server, true, &["app.orders"]), [(SubjectKind::Table, "app.orders".into())]);
    assert_eq!(found(of_server, true, &[]), [(SubjectKind::Server, "db-host-1".into())]);
    assert_eq!(found(of_database, false, &["app.orders"]).len(), 1);
    for (scope, of_a_server) in [(of_server, false), (of_database, true), (None, true), (None, false)] {
        assert_eq!(found(scope, of_a_server, &["app.orders"]), [], "{scope:?} {of_a_server}");
    }
}

#[test]
fn two_sessions_of_two_statements_are_two_queries() {
    let title =
        |statements: &[&[&str]]| reported(statements.iter().map(|statements| graph(AT, statements)).collect()).title;
    assert!(title(&[&["a", "b"]]).starts_with("Two queries"));
    assert!(title(&[&["a", "b"], &["B", " a"]]).starts_with("Two queries"), "the same two again");
    assert!(title(&[&["a", "b"], &["a", "c"]]).starts_with("Two transactions"));
    assert!(title(&[&["a", "b", "a"]]).starts_with("Three transactions"));
    assert!(title(&[&["a"]]).starts_with("Two transactions"), "it takes two");
}

#[test]
fn a_deadlock_without_a_time_is_counted_apart() {
    let dated = reported(vec![graph(AT, &["a", "b"])]);
    assert_eq!(dated.confidence, Confidence::High);
    assert!(dated.title.contains("deadlocked once in the last day"), "{}", dated.title);
    assert_eq!(dated.caveats, [""; 0]);
    let undated = reported(vec![graph(None, &["a", "b"])]);
    assert_eq!(undated.confidence, Confidence::Medium);
    assert!(undated.title.contains("at an unknown time"), "{}", undated.title);
    assert_eq!(undated.caveats, ["When it happened is unknown, so it may be from long ago."]);
    let kept = reported_by(&KEEPS_THE_LATEST, |report| report.deadlocks = vec![graph(None, &["a", "b"])]);
    assert_eq!(kept.caveats, [culprit_model::i18n::t(LATEST, &[])], "a server that keeps one says what to do about it");
    let both = reported(vec![graph(AT, &["a", "b"]), graph(None, &["a", "b"])]);
    assert!(both.title.contains("once in the last day, and 1 more at an unknown time"), "{}", both.title);
    assert_eq!((both.metrics[0].value, both.impact.label.as_str()), (2.0, "2 deadlocks"));
    let week = reported_by(&PROFILE, |report| {
        report.deadlocks = vec![graph(AT, &["a", "b"])];
        report.since_hours = 168.0;
    });
    assert!(!week.title.contains("in the last day"), "{}", week.title);
}

/// An engine that keeps only its latest deadlock says it happened at least once.
#[test]
fn the_latest_deadlock_is_never_a_count() {
    let latest = |at| reported_by(&KEEPS_THE_LATEST, |report| report.deadlocks = vec![graph(at, &["a", "b"])]);
    assert!(latest(AT).title.contains("deadlocked at least once, most recently"), "{}", latest(AT).title);
    assert_eq!(latest(AT).impact.label, "at least 1 deadlock");
    assert!(latest(None).title.contains("at an unknown time"), "{}", latest(None).title);
}

#[test]
fn the_rolled_back_session_is_said_by_whatever_names_it() {
    let rolled_back = |change: fn(&mut DeadlockProcess)| {
        let mut graph = graph(AT, &["a", "b"]);
        graph.processes[1].victim = true;
        change(&mut graph.processes[1]);
        let found = reported(vec![graph]);
        found.metrics.into_iter().find(|metric| metric.label == "Rolled back").and_then(|metric| metric.text)
    };
    assert_eq!(rolled_back(|_| ()), None);
    assert_eq!(rolled_back(|process| process.session = Some("7".into())).as_deref(), Some("session 7"));
    assert_eq!(rolled_back(|process| process.login = Some("app".into())).as_deref(), Some("a session of login app"));
    assert_eq!(rolled_back(|process| process.application = Some("api".into())).as_deref(), Some("a session of api"));
    let named = rolled_back(|process| {
        (process.session, process.login, process.application) =
            (Some("7".into()), Some("app".into()), Some("api".into()));
    });
    assert_eq!(named.as_deref(), Some("session 7 (api)"));
}

/// The first fix leads. When it has nothing to run, the first one that does is offered beside it.
#[test]
fn a_fix_without_sql_offers_the_next_one_that_has_it() {
    let sql = || {
        let mut statement = culprit_model::AdviceSql::builder();
        statement.number(7);
        Some(statement.build())
    };
    let fix = |title: Message, runs: bool, kind| DeadlockFix {
        title: title.render(),
        messages: DeadlockFixMessages { title: Some(title), detail: None },
        sql: if runs { sql() } else { None },
        kind: Some(kind),
        ..Default::default()
    };
    let offered = |fixes: Vec<DeadlockFix>| {
        let mut graph = graph(AT, &["a", "b"]);
        graph.fixes = fixes;
        let fix = reported(vec![graph]).fix.unwrap();
        (fix.summary.contains(" Or "), fix.sql.is_some())
    };
    use DeadlockFixKind::{ReadCommittedSnapshot, Retry, SameOrder, WriteLock};
    let order = |runs| fix(message!("core.deadlock.fix.same_order.title"), runs, SameOrder);
    assert_eq!(offered(vec![order(false)]), (false, false));
    let lock_first = |runs| fix(message!("core.deadlock.fix.write_lock.title"), runs, WriteLock);
    assert_eq!(offered(vec![order(false), lock_first(true)]), (true, true));
    assert_eq!(offered(vec![order(false), lock_first(false)]), (false, false));
    let try_again = fix(message!("core.deadlock.fix.retry.title"), true, Retry);
    assert_eq!(offered(vec![order(false), try_again]), (false, false));
    let snapshot = fix(message!("core.deadlock.fix.rcsi.title"), true, ReadCommittedSnapshot);
    assert_eq!(offered(vec![order(true), snapshot]), (false, true));
}

#[test]
fn a_shared_copy_keeps_the_statement_of_a_fix() {
    let mut statement = culprit_model::AdviceSql::builder();
    statement.number(7);
    let owner = culprit_check_kit::test_support::profile::engine();
    let mut graph = graph(AT, &["a", "b"]);
    // It says whose SQL its advice has.
    classify_in(&PROFILE, &mut graph);
    graph.fixes = vec![DeadlockFix {
        messages: DeadlockFixMessages {
            title: Some(message!("core.deadlock.fix.rcsi.title")),
            detail: Some(message!("core.deadlock.fix.rcsi.detail")),
        },
        sql: Some(statement.build()),
        ..Default::default()
    }];
    let receipt = crate::blocking::made_up_engine::event_receipt();
    let action = incident::retained(vec![graph], owner, &receipt).unwrap().action.unwrap();
    assert!(action.render().ends_with("\n7"), "{}", action.render());
    assert_eq!(action.shared(PROFILE.grammar()).unwrap().render(), action.render());
}

/// Whatever can't be saved with an incident is left out where it is saved, and named there.
#[test]
fn a_session_with_a_very_long_statement_stays_in_its_incident() {
    let long = format!("SELECT {}", "x".repeat(100_000));
    let mut graph = graph(AT, &[&long, "SELECT y", " "]);
    graph.processes[0].victim = true;
    let owner = culprit_check_kit::test_support::profile::engine();
    let receipt = crate::blocking::made_up_engine::event_receipt();
    let incident = incident::retained(vec![graph], owner, &receipt).unwrap();
    let took_part = &incident.participants.entries;
    let with_statement = took_part.iter().filter(|session| !session.statements.is_empty()).count();
    assert_eq!((took_part.len(), with_statement), (3, 2), "the third session has no text, and it took part");
}

/// What a saved capture with one deadlock of `graph` says, if it came back so often in a day.
fn after_a_day(times: u32, all_told: bool) -> Vec<Finding> {
    let deadlock = graph(AT, &["a", "b"]);
    let again = RepeatedDeadlock {
        group: deadlock.group(),
        times,
        hours: 24.0,
        incidents: vec![Digest::sha256(b"newest"), Digest::sha256(b"first")],
        all_told,
    };
    let report = DeadlockReport {
        scope: Some(MeasurementScope::Database),
        deadlocks: vec![deadlock],
        since_hours: 0.1,
        ..Default::default()
    };
    let scan = ScanFixture::healthy().with(|fields| fields.deadlocks = Some(report)).admit();
    findings(&scan.with_repeated_deadlocks([again]), &DeadlocksDiagnosis)
}

#[test]
fn a_deadlock_that_an_incident_tells_is_no_finding_until_it_is_a_pattern() {
    assert!(after_a_day(1, true).is_empty() && after_a_day(LEAST_TIMES - 1, true).is_empty());
    let [pattern] = &after_a_day(LEAST_TIMES, true)[..] else { panic!("one pattern") };
    let title = "Two transactions deadlocked at least 3 times in the last day (";
    assert!(pattern.title.starts_with(title), "nobody has read the other two again: {}", pattern.title);
    assert_eq!((pattern.severity, pattern.impact.label.as_str()), (Severity::Medium, "3 deadlocks"));
    assert_eq!(pattern.facts.incidents, [Digest::sha256(b"newest"), Digest::sha256(b"first")]);
    assert_eq!(after_a_day(10, true)[0].severity, Severity::High);
}

#[test]
fn a_deadlock_that_no_incident_tells_is_a_finding_the_first_time() {
    let [once] = &after_a_day(1, false)[..] else { panic!("nobody else says it") };
    assert!(once.title.starts_with("Two queries deadlocked at least once in the last day ("), "{}", once.title);
    assert_eq!(once.severity, Severity::Low);
}

#[test]
fn an_incident_says_from_the_second_time_on_how_often_it_happened() {
    let said = |times, here, kinds| Some(incident::CameBack { times, here, kinds }.sentence()?.render());
    assert_eq!(said(1, 1, 1), None);
    let again = "The same deadlock happened at least 2 times in 24 hours, including this one.";
    assert_eq!(said(2, 1, 1).as_deref(), Some(again));
    // Ten of them in one report are no sign that it came back.
    assert_eq!(said(10, 10, 1), None);
    let again =
        "The one that came back most often happened at least 11 times in 24 hours, including those of this moment.";
    assert_eq!([said(11, 10, 1), said(11, 1, 2)], [Some(again.to_owned()), Some(again.to_owned())]);
}
