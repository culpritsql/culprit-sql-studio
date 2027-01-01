use super::*;
use crate::health::{
    CollectorHealth,
    readiness::tests::{attempt, changed, is, pass, two_pools},
    tests::{Inventory, event, status, wait},
};
use crate::service::SourceNotice;
use culprit_model::{
    SourceState, StateSourceCoverage,
    error::{Error, ErrorCode, SourceRefusal},
    error_detail::OutboxProblem,
};
use culprit_protocol::{CollectionStatus, FleetCollectionEvent, FleetWork};

const MINUTE: i64 = 60_000;

fn metrics(health: &CollectorHealth) -> Vec<String> {
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    let lines = metrics.lines().filter_map(|line| line.strip_prefix("culprit_collector_database_unread_seconds{"));
    lines.map(str::to_owned).collect()
}
fn lines(health: &CollectorHealth) -> Vec<String> {
    let (_, lines) = health.readiness().unwrap();
    lines.iter().filter_map(|line| line.strip_prefix("database-unread: ")).map(str::to_owned).collect()
}
/// An attempt of the poll, with whatever is special about it.
fn poll(health: &CollectorHealth, status: CollectionStatus, change: impl FnOnce(&mut FleetCollectionEvent)) {
    let mut event = FleetCollectionEvent { target: "poll".into(), connection: "poll".into(), ..event(status) };
    change(&mut event);
    health.collection(&event).unwrap();
}

#[test]
fn a_database_is_named_with_the_time_and_the_reason_once_nobody_has_read_it_for_15_minutes() {
    let health = two_pools();
    for database in ["poll", "catalog"] {
        attempt(&health, database, CollectionStatus::Complete, None);
    }
    let read_at = crate::clock::now().timestamp_millis();
    pass(&health, 14);
    attempt(&health, "poll", CollectionStatus::Incomplete(CollectionStop::TimedOut), None);
    is(&health, true, &["reads-failing"], "a rest after a failure can take as long");
    pass(&health, 1);
    is(&health, true, &["reads-failing", "database-unread"], "the catalog is read less often");
    let expected = "Nothing has been read from poll for 15 min. The last read ran out of time.\n";
    assert_eq!(lines(&health), [expected]);
    let [metric] = &metrics(&health)[..] else { panic!("one database") };
    let (labels, seconds) = metric.rsplit_once("} ").unwrap();
    assert_eq!(
        labels,
        r#"connection="poll",target="poll",missing="everything",incidents_unseen="false",reason="late""#
    );
    assert!((900..930).contains(&seconds.parse::<i64>().unwrap()), "{metric}");
    let unread = health.unread().unwrap();
    assert!((unread[0].since_ms + 15 * MINUTE).abs_diff(read_at) < 30_000, "{unread:?}");
    assert_eq!(health.unread().unwrap(), unread, "it isn't saved again as long as nothing changes");

    pass(&health, 15);
    assert_eq!(health.unread().unwrap().len(), 2, "by now the catalog should have been read too");
    attempt(&health, "poll", CollectionStatus::Complete, None);
    let [catalog] = &health.unread().unwrap()[..] else { panic!("the poll is read again") };
    assert_eq!(catalog.target, "catalog");
    health.source_disabled().unwrap();
    assert!(health.unread().unwrap().is_empty() && metrics(&health).is_empty(), "it only delivers now");
}

#[test]
fn each_reason_has_a_word_of_its_own_and_none_of_them_makes_the_collector_unready() {
    let reason = |health: &CollectorHealth| {
        pass(health, 16);
        attempt(health, "catalog", CollectionStatus::Complete, None);
        let unread = health.unread().unwrap();
        assert_eq!(unread.len(), 1, "{unread:?}");
        assert!(lines(health)[0].contains("16 min"), "{:?}", lines(health));
        assert_eq!(unread[0].missing, MissingRead::Everything);
        word(&unread[0].missing, unread[0].cause.as_ref())
    };
    let stopped = CollectionStatus::Incomplete;
    for (stop, kind, expected) in [
        (CollectionStop::Pressure, None, "busy"),
        (CollectionStop::PressureUnavailable, None, "load-unknown"),
        (CollectionStop::TimedOut, None, "late"),
        (CollectionStop::SourceUnavailable, Some(DatabaseFailure::Unavailable), "unreachable"),
        (CollectionStop::DatabaseUnavailable, Some(DatabaseFailure::Unavailable), "unavailable"),
        (CollectionStop::SourceUnavailable, Some(DatabaseFailure::Permission), "denied"),
        (CollectionStop::SourceUnavailable, Some(DatabaseFailure::Other), "failed"),
        (CollectionStop::SourceUnavailable, None, "failed"),
    ] {
        let health = two_pools();
        let error = kind.map(|kind| Error::database(ErrorCode::QueryFailed, kind, None));
        poll(&health, stopped(stop), |event| {
            event.diagnostic = error.as_ref().and_then(|error| error.diagnostic().cloned());
        });
        assert_eq!(reason(&health), expected, "{stop:?}");
        assert!(health.ready().unwrap(), "{stop:?}: the other database is read");
    }
    assert_eq!(reason(&two_pools()), "unknown", "nobody has tried");

    // A server that lets nobody in says nothing itself, so the time of the last try is told as well.
    let health = two_pools();
    let no_connection = |health: &CollectorHealth| {
        attempt(health, "poll", stopped(CollectionStop::NoConnection), None);
        crate::clock::now().timestamp_millis()
    };
    let tried_at = no_connection(&health);
    assert_eq!(reason(&health), "no-connection");
    let Some(UnreadCause::NoConnection { tried_ms }) = health.unread().unwrap()[0].cause else { panic!("no cause") };
    // `reason` lets 16 minutes pass by moving everything back.
    assert!((tried_ms + 16 * MINUTE).abs_diff(tried_at) < 30_000, "{tried_ms} {tried_at}");
    let said = &lines(&health)[0];
    let tried = format::iso_from_epoch(tried_ms as f64 / 1_000.0);
    let expected = format!(
        "Nothing has been read from poll for 16 min. Its server doesn't accept a connection, last tried at {tried}. Either \
         it can't be reached, or it is too busy or too full to answer.\n"
    );
    assert_eq!(*said, expected);
    no_connection(&health);
    let Some(UnreadCause::NoConnection { tried_ms: later }) = health.unread().unwrap()[0].cause else { panic!() };
    assert!(later >= tried_ms + 15 * MINUTE, "it is the last try that counts");

    // What a server refuses is told in its own words, also after a timeout in between.
    let health = two_pools();
    let refusal = SourceRefusal::switched_off("performance_schema");
    let error = refusal.clone().into_error();
    poll(&health, stopped(CollectionStop::SourceUnavailable), |event| event.diagnostic = error.diagnostic().cloned());
    poll(&health, stopped(CollectionStop::TimedOut), |_| {});
    assert_eq!(reason(&health), "refused");
    assert!(lines(&health)[0].contains(&refusal.message().render()), "{:?}", lines(&health));

    // These keep every read away.
    let health = two_pools();
    health.group_wait(&wait("pool", 1, None)).unwrap();
    assert_eq!(reason(&health), "held");
    let health = two_pools();
    health.source_notice(&SourceNotice::Changed(changed("poll"))).unwrap();
    assert_eq!(reason(&health), "changed");
    let health = two_pools();
    health.outbox_refusal(Some(&OutboxProblem::CapturesFull.error())).unwrap();
    assert_eq!(reason(&health), "room");
    let health = two_pools();
    let unusable = |connection: &str| SourceNotice::Unusable { connection: connection.into(), cause: "wrong".into() };
    health.source_notice(&unusable("poll")).unwrap();
    assert_eq!(reason(&health), "unusable");
    health.source_notice(&unusable("without-reads")).unwrap();
    assert_eq!(lines(&health).len(), 2, "nothing of this one is scheduled, so only its connection is known");
}

/// Another product has what this read asks for. Nobody tries it again, and nobody has to do anything.
#[test]
fn a_read_that_its_server_doesnt_have_is_no_problem_however_long_nobody_asks_again() {
    let health = two_pools();
    let answered = |refusal: SourceRefusal, status| {
        let error = refusal.into_error();
        let change = |event: &mut FleetCollectionEvent| {
            event.native_coverage = Some(SourceState::NotApplicable);
            event.diagnostic = error.diagnostic().cloned();
        };
        poll(&health, status, change);
    };
    answered(SourceRefusal::NOT_OFFERED, CollectionStatus::Complete);
    pass(&health, 60);
    attempt(&health, "catalog", CollectionStatus::Complete, None);
    is(&health, true, &[], "the other database is read");
    assert_eq!((lines(&health), metrics(&health)), (vec![], vec![]));
    let reply = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    let of_the_read = |name: &str| {
        let is_it = |line: &&str| line.starts_with(&format!("culprit_collector_schedule_{name}{{connection=\"poll\""));
        reply.lines().filter(is_it).collect::<Vec<_>>()
    };
    assert!(of_the_read("native_coverage")[0].contains("state=\"not-applicable\""));
    assert!(of_the_read("overdue")[0].ends_with(" 0") && of_the_read("failed")[0].ends_with(" 0"));
    assert!(of_the_read("refused").is_empty() && reply.contains("culprit_collector_monitoring_gaps 0\n"));

    // After another start the server has it, and refuses it. From then on it counts again.
    answered(
        SourceRefusal::switched_off("performance_schema"),
        CollectionStatus::Incomplete(CollectionStop::SourceUnavailable),
    );
    pass(&health, 16);
    attempt(&health, "catalog", CollectionStatus::Complete, None);
    assert_eq!(lines(&health).len(), 1);
}

/// It counts what the server said, not whether the read was complete.
#[test]
fn an_answer_of_the_server_counts_and_what_the_collector_does_without_it_does_not() {
    let unread = |status, change: fn(&mut FleetCollectionEvent)| {
        let health = two_pools();
        pass(&health, 16);
        poll(&health, status, change);
        health.unread().unwrap().len()
    };
    let (complete, stopped) = (|| CollectionStatus::Complete, CollectionStatus::Incomplete);
    assert_eq!(unread(complete(), |_| {}), 0);
    assert_eq!(unread(complete(), |event| event.work = FleetWork::DiscoverIntervals), 0);
    assert_eq!(unread(complete(), |event| event.native_coverage = Some(SourceState::Empty)), 0);
    assert_eq!(unread(stopped(CollectionStop::SourceNotReady), |_| {}), 0, "it said that there is nothing yet");
    assert_eq!(unread(stopped(CollectionStop::ClockMovedBack), |_| {}), 1, "nobody asked the server");
    let part = |event: &mut FleetCollectionEvent| event.native_coverage = Some(SourceState::Partial);
    assert_eq!(unread(stopped(CollectionStop::RowLimit), part), 0, "a part came");
    assert_eq!(unread(stopped(CollectionStop::RowLimit), |_| {}), 1);
    assert_eq!(unread(complete(), |event| event.work = FleetWork::SkipCommitted), 1, "nobody asked the server");
    let nothing = |event: &mut FleetCollectionEvent| event.native_coverage = Some(SourceState::Unavailable);
    assert_eq!(unread(complete(), nothing), 1, "none of its sources could be read");
}

#[test]
fn a_read_that_rests_on_purpose_after_an_answer_is_not_missing() {
    let health = two_pools();
    attempt(&health, "poll", CollectionStatus::Complete, Some(30 * 60));
    pass(&health, 20);
    assert!(health.unread().unwrap().is_empty(), "the next one is allowed after half an hour");
    pass(&health, 11);
    assert_eq!(health.unread().unwrap().len(), 2, "that is over");
    // A failure makes it rest too, and then something is missing.
    let health = two_pools();
    attempt(&health, "poll", CollectionStatus::Incomplete(CollectionStop::TimedOut), Some(30 * 60));
    pass(&health, 20);
    assert_eq!(health.unread().unwrap().len(), 1);
}

#[test]
fn a_collector_that_waited_for_its_start_counts_from_then_on() {
    let health = CollectorHealth::new(&Inventory(&[("poll", "pool")]), "alpha").unwrap();
    pass(&health, 60);
    assert!(health.unread().unwrap().is_empty(), "it hasn't begun to read");
    health.initialized().unwrap();
    health.outbox(&status(0)).unwrap();
    assert!(health.unread().unwrap().is_empty());
    pass(&health, 15);
    let ago = crate::clock::now().timestamp_millis() - health.unread().unwrap()[0].since_ms;
    assert!(ago.abs_diff(15 * MINUTE) < 30_000, "{ago}");
}

#[test]
fn twenty_databases_are_named_one_by_one_and_the_others_are_counted() {
    let database = |target: usize| UnreadDatabase {
        target: format!("orders-{target}"),
        connection: "orders".into(),
        missing: MissingRead::Everything,
        incidents_unseen: false,
        since_ms: 0,
        cause: None,
    };
    let unread = (0..23).map(database).collect::<Vec<_>>();
    let lines = sentences(&unread, 60 * MINUTE);
    assert_eq!(lines.len(), 21);
    let first = "Nothing has been read from orders (orders-0) for 1 h. The collector knows no reason for it.";
    assert_eq!(lines[0], first, "a pool can use the connection of its database");
    assert_eq!(lines[20], "Other databases with something unread: 3. The metrics name all of them.");
    assert_eq!(sentences(&unread[..20], 0).len(), 20);
    let watched = UnreadDatabase { incidents_unseen: true, ..database(0) };
    assert_eq!(sentences(&[watched], 60 * MINUTE), [format!("{first} A new incident there would go unnoticed.")]);
}

/// Database `watch` with a read that looks for incidents and another one, both every minute.
fn watched() -> CollectorHealth {
    let health = CollectorHealth::new(&Inventory(&[("watch", "pool"), ("other", "pool")]), "alpha").unwrap();
    health.initialized().unwrap();
    health.outbox(&status(0)).unwrap();
    health
        .with(|state| {
            let key = state.schedules.keys().find(|(target, _)| target == "other").unwrap().clone();
            let other = Schedule { connection: "watch".into(), ..state.schedules.remove(&key).unwrap() };
            state.schedules.insert(("watch".into(), "other".into()), other);
        })
        .unwrap();
    health
}
/// What one of the two reads met.
fn read(health: &CollectorHealth, schedule: &str, status: CollectionStatus, coverage: Option<SourceState>) {
    let schedule = if schedule == "other" { schedule.to_owned() } else { event(status.clone()).schedule };
    let (target, connection, native_coverage) = ("watch".into(), "watch".into(), coverage);
    let event = FleetCollectionEvent { target, connection, schedule, native_coverage, ..event(status) };
    health.collection(&event).unwrap();
}
/// A complete poll that lacks these sources.
fn read_without(health: &CollectorHealth, stops: &[(&str, Option<CollectionStop>)]) {
    let unavailable = |&(source, stop): &(&str, Option<CollectionStop>)| {
        StateSourceCoverage::unavailable(source.into(), ErrorCode::QueryFailed, stop)
    };
    let (target, connection) = ("watch".into(), "watch".into());
    let unavailable_sources = stops.iter().map(unavailable).collect();
    let complete = event(CollectionStatus::Complete);
    health.collection(&FleetCollectionEvent { target, connection, unavailable_sources, ..complete }).unwrap();
}
/// What the metric says is missing of the database, and why. It is there once or not at all.
fn missing(health: &CollectorHealth) -> Option<(String, String)> {
    let metrics = metrics(health);
    assert!(metrics.len() <= 1, "{metrics:?}");
    let labels = metrics.first()?.strip_prefix(r#"connection="watch",target="watch",missing=""#).unwrap();
    let (missing, reason) = labels.split_once(r#"",incidents_unseen="true",reason=""#).unwrap();
    Some((missing.to_owned(), reason.split_once('"').unwrap().0.to_owned()))
}
fn is_missing(missing: &str, reason: &str) -> Option<(String, String)> {
    Some((missing.to_owned(), reason.to_owned()))
}

/// The other reads of the database are answered, so nothing else would tell it.
#[test]
fn a_database_whose_read_for_incidents_has_no_answer_is_named_before_the_next_quarter_of_an_hour() {
    let late = || CollectionStatus::Incomplete(CollectionStop::TimedOut);
    let health = watched();
    read(&health, "watch", CollectionStatus::Complete, None);
    pass(&health, 2);
    read(&health, "watch", late(), None);
    read(&health, "other", CollectionStatus::Complete, None);
    is(&health, true, &[], "one failure can be an accident");
    for minutes in [2, 14] {
        pass(&health, minutes);
        read(&health, "watch", late(), None);
        read(&health, "other", CollectionStatus::Complete, None);
        is(&health, true, &["database-unread"], "the other read is complete");
    }
    let expected = "A new incident on watch would go unnoticed: the read that looks for incidents hasn't been complete for \
                    18 min. The last read ran out of time.\n";
    assert_eq!(lines(&health), [expected]);
    assert_eq!(missing(&health), is_missing("incidents", "late"));

    // Once nobody reads the database at all, one line says that instead.
    pass(&health, 15);
    read(&health, "watch", late(), None);
    let words = ["every-read-failing", "reads-late", "database-unread"];
    is(&health, false, &words, "the other read didn't come any more");
    let expected = "Nothing has been read from watch for 15 min. The last read ran out of time. A new incident there would go \
                    unnoticed.\n";
    assert_eq!(lines(&health), [expected]);
    assert_eq!(missing(&health), is_missing("everything", "late"));

    read(&health, "watch", CollectionStatus::Complete, None);
    is(&health, true, &["reads-late"], "it looks for incidents again");
    assert_eq!(missing(&health), None);
}

#[test]
fn only_a_read_that_was_tried_and_showed_nothing_leaves_incidents_unseen() {
    let unseen = |status: CollectionStatus, coverage| {
        let health = watched();
        read(&health, "watch", CollectionStatus::Complete, None);
        pass(&health, 5);
        read(&health, "watch", status, coverage);
        missing(&health)
    };
    let because = |reason| is_missing("incidents", reason);
    let stopped = CollectionStatus::Incomplete;
    let busy = unseen(stopped(CollectionStop::Pressure), None);
    assert_eq!(busy, because("busy"), "it waits on purpose, but nobody looks");
    assert_eq!(unseen(stopped(CollectionStop::DatabaseUnavailable), None), because("unavailable"));
    let nothing = Some(SourceState::Unavailable);
    assert_eq!(unseen(CollectionStatus::Complete, nothing), because("unknown"), "none of its sources could be read");
    assert_eq!(unseen(CollectionStatus::Complete, Some(SourceState::Partial)), None);
    assert_eq!(unseen(CollectionStatus::Complete, None), None);

    // The other read's failures don't keep anybody from looking for incidents.
    let health = watched();
    pass(&health, 5);
    read(&health, "other", stopped(CollectionStop::TimedOut), None);
    assert_eq!(missing(&health), None, "the read for incidents wasn't tried, which is late and not unseen");
    read(&health, "watch", stopped(CollectionStop::TimedOut), None);
    assert_eq!(missing(&health), because("late"), "it never had an answer since the start");
    health.group_wait(&wait("pool", 1, None)).unwrap();
    assert_eq!(missing(&health), None, "the group is held, which has a reason of its own");
    health.source_disabled().unwrap();
    assert_eq!(missing(&health), None, "it only delivers now");
}

/// The rest of the poll is there, so the poll itself doesn't fail.
#[test]
fn a_source_that_has_too_much_for_one_read_is_named_until_a_poll_has_it_again() {
    let health = watched();
    let polled = |minutes, stops: &[(&str, Option<CollectionStop>)]| {
        pass(&health, minutes);
        read(&health, "other", CollectionStatus::Complete, None);
        read_without(&health, stops);
        lines(&health)
    };
    let too_much = [("failures", Some(CollectionStop::RowLimit))];
    assert!(polled(0, &too_much).is_empty(), "one poll can be an accident");
    let line = "The reads of watch have had nothing from failures for 20 min. The server has more for that than one \
                statement may go over. Incidents that only show there go unnoticed.\n";
    assert_eq!(polled(20, &too_much), [line]);
    assert_eq!(missing(&health), is_missing("sources", "too-much"));
    // Two sources are still one database, and the time and the reason are those of the first one.
    let both = [("runs", Some(CollectionStop::TimedOut)), ("failures", Some(CollectionStop::ByteLimit))];
    polled(0, &both);
    let [line] = &polled(10, &both)[..] else { panic!("one database") };
    assert!(line.starts_with("The reads of watch have had nothing from failures, runs for 30 min. "), "{line}");
    let [line] = &polled(0, &both[..1])[..] else { panic!("the runs are still missing") };
    let slow = "The reads of watch have had nothing from runs for 10 min. The server answers that too slowly. ";
    assert!(line.starts_with(slow), "{line}");
    for stops in [&[("plans", None), ("rows", Some(CollectionStop::QueryLimit))][..], &[]] {
        polled(0, stops);
        assert!(polled(20, stops).is_empty(), "no limit of the source: {stops:?}");
    }
}

/// A source is missing first, then nobody looks for incidents any more, and in the end nobody reads the database.
#[test]
fn a_database_that_lacks_several_things_is_named_once_with_the_worst() {
    let health = watched();
    let too_much = [("failures", Some(CollectionStop::RowLimit))];
    let late = || CollectionStatus::Incomplete(CollectionStop::TimedOut);
    for minutes in [0, 5] {
        pass(&health, minutes);
        read_without(&health, &too_much);
        read(&health, "other", CollectionStatus::Complete, None);
    }
    assert_eq!(missing(&health), is_missing("sources", "too-much"));
    pass(&health, 5);
    read(&health, "watch", late(), None);
    read(&health, "other", CollectionStatus::Complete, None);
    assert_eq!(missing(&health), is_missing("incidents", "late"));
    pass(&health, 16);
    read(&health, "watch", late(), None);
    assert_eq!(missing(&health), is_missing("everything", "late"));
    assert_eq!(health.unread().unwrap().len(), 1);
    assert_eq!(lines(&health).len(), 1);
    // The next complete poll still lacks the source, and says since when.
    read_without(&health, &too_much);
    assert_eq!(missing(&health), is_missing("sources", "too-much"));
    assert!(lines(&health)[0].contains(" for 26 min. "), "{:?}", lines(&health));
}

#[test]
fn the_worst_comes_first_and_among_the_same_the_longest() {
    let health = CollectorHealth::new(&Inventory(&[("watch", "a"), ("poll", "b"), ("catalog", "c")]), "alpha").unwrap();
    health.initialized().unwrap();
    health.outbox(&status(0)).unwrap();
    let late = CollectionStatus::Incomplete(CollectionStop::TimedOut);
    attempt(&health, "poll", CollectionStatus::Complete, None);
    attempt(&health, "watch", CollectionStatus::Complete, None);
    pass(&health, 16);
    attempt(&health, "catalog", CollectionStatus::Complete, None);
    pass(&health, 16);
    health
        .with(|state| {
            let watch = state.schedules.values_mut().find(|schedule| schedule.connection == "watch").unwrap();
            watch.last_answer = Some(Instant::now());
        })
        .unwrap();
    attempt(&health, "watch", late, None);
    let unread = health.unread().unwrap();
    let names = unread.iter().map(|database| database.target.as_str()).collect::<Vec<_>>();
    assert_eq!(names, ["poll", "catalog", "watch"], "{unread:?}");
}

/// The reads are answered, so nothing else would tell it.
#[test]
fn a_database_whose_incidents_stand_still_is_named_with_the_time_what_is_lost_and_the_rule() {
    let health = watched();
    let began = crate::clock::now().timestamp_millis();
    read(&health, "watch", CollectionStatus::Complete, None);
    read(&health, "other", CollectionStatus::Complete, None);
    let still = |why| BTreeMap::from([("watch".to_owned(), Standstill { since_ms: began, why })]);
    let rule = || Some("diagnostic.commit.rows".to_owned());
    let content = DiagnosisRefusal::Content { rule: rule() };
    health.standstills(still(content.clone())).unwrap();
    let (missing_part, reason) = missing(&health).unwrap();
    assert_eq!((missing_part.as_str(), reason.as_str()), ("diagnoses", "rule"));
    let since = format::iso_from_epoch(began as f64 / 1_000.0);
    let expected = format!(
        "The incidents of watch have stood still since {since}, and no new ones open. Its reads are answered, but none of \
         its last samples could be used. Each of them breaks a rule of Culprit. Please report it: diagnostic.commit.rows\n"
    );
    assert_eq!(lines(&health), [expected]);
    let [named] = &health.unread().unwrap()[..] else { panic!("one database") };
    let cause = Some(UnreadCause::Unused { why: content });
    assert_eq!((&named.missing, named.since_ms, &named.cause), (&MissingRead::Diagnoses, began, &cause));
    assert!(named.incidents_unseen && health.ready().unwrap());

    for (why, expected, said) in [
        (DiagnosisRefusal::ClockWentBack, "clock", "The incidents go on once it has caught up."),
        (DiagnosisRefusal::HistoryMissing, "history", "The archive lacks earlier samples that they continue."),
        (DiagnosisRefusal::Quarantined { rule: rule() }, "damaged", "report this rule: diagnostic.commit.rows"),
    ] {
        health.standstills(still(why)).unwrap();
        assert_eq!(missing(&health), is_missing("diagnoses", expected));
        assert!(lines(&health)[0].contains(said), "{:?}", lines(&health));
    }
    // That nobody reads it any more is worse.
    pass(&health, 16);
    read(&health, "watch", CollectionStatus::Incomplete(CollectionStop::TimedOut), None);
    assert_eq!(missing(&health), is_missing("everything", "late"));
    health.standstills(BTreeMap::new()).unwrap();
    read(&health, "watch", CollectionStatus::Complete, None);
    assert!(health.unread().unwrap().is_empty());
}
