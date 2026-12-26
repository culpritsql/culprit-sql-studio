use super::*;
use crate::health::{
    CollectorHealth,
    readiness::tests::{attempt, changed, is, pass, two_pools},
    tests::{Inventory, event, status, wait},
};
use crate::service::SourceNotice;
use culprit_model::{
    SourceState,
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
    assert_eq!(labels, r#"connection="poll",target="poll",reason="late""#);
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
        word(unread[0].cause.as_ref())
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
    let refusal = SourceRefusal::ReadOnly;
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
        since_ms: 0,
        cause: None,
    };
    let unread = (0..23).map(database).collect::<Vec<_>>();
    let lines = sentences(&unread, 60 * MINUTE);
    assert_eq!(lines.len(), 21);
    let first = "Nothing has been read from orders (orders-0) for 1 h. The collector knows no reason for it.";
    assert_eq!(lines[0], first, "a pool can use the connection of its database");
    assert!(lines[20].contains(": 3."), "{}", lines[20]);
    assert_eq!(sentences(&unread[..20], 0).len(), 20);
}

#[test]
fn a_source_that_has_too_much_for_one_read_is_named_until_a_poll_has_it_again() {
    use culprit_model::StateSourceCoverage;
    let health = two_pools();
    let poll = |stops: &[(&str, Option<CollectionStop>)], delay: Option<u64>| {
        poll(&health, CollectionStatus::Complete, |event| {
            event.followup_delay_ms = delay;
            let unavailable = |&(source, stop): &(&str, Option<CollectionStop>)| {
                StateSourceCoverage::unavailable(source.into(), ErrorCode::QueryFailed, stop)
            };
            event.unavailable_sources = stops.iter().map(unavailable).collect();
        });
        let (ready, lines) = health.readiness().unwrap();
        assert!(ready, "the rest of the poll is there");
        lines.into_iter().filter_map(|line| line.strip_prefix("source-unread: ").map(str::to_owned)).collect::<Vec<_>>()
    };
    let limited = [("runs", Some(CollectionStop::TimedOut)), ("failures", Some(CollectionStop::RowLimit))];
    let [line] = &poll(&limited, None)[..] else { panic!("one database") };
    assert!(line.starts_with("The last poll of poll has nothing from failures, runs. "), "{line}");
    assert_eq!(poll(&[], Some(5)).len(), 1, "a question about one incident doesn't read them");
    assert_eq!(poll(&[("failures", Some(CollectionStop::ByteLimit))], None).len(), 1);
    assert!(
        poll(&[("plans", None), ("rows", Some(CollectionStop::QueryLimit))], None).is_empty(),
        "no limit of its own"
    );
    assert!(poll(&[], None).is_empty());
}
