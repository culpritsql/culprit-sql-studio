use super::*;
use crate::health::tests::{Inventory, event, outage, status, wait};
use culprit_model::error_detail::OutboxProblem;

/// Whether the collector is ready, and the word of each line.
pub fn reasons(health: &CollectorHealth) -> (bool, Vec<String>) {
    let (ready, lines) = health.readiness().unwrap();
    let word = |line: &String| line.split_once(": ").unwrap().0.to_owned();
    (ready, lines.iter().map(word).collect())
}
pub(in crate::health) fn is(health: &CollectorHealth, ready: bool, words: &[&str], why: &str) {
    assert_eq!(reasons(health), (ready, words.iter().map(|word| (*word).to_owned()).collect()), "{why}");
}

/// A poll every minute in one pool, and a catalog every ten minutes in another.
pub(in crate::health) fn two_pools() -> CollectorHealth {
    let health = CollectorHealth::new(&Inventory(&[("poll", "pool"), ("catalog", "other")]), "alpha").unwrap();
    health.initialized().unwrap();
    health.outbox(&status(0)).unwrap();
    health
        .with(|state| {
            let catalog = state.schedules.values_mut().find(|schedule| schedule.connection == "catalog").unwrap();
            catalog.maximum_silence *= 10;
        })
        .unwrap();
    health
}
pub(in crate::health) fn attempt(
    health: &CollectorHealth,
    database: &str,
    status: CollectionStatus,
    rest: Option<u32>,
) {
    let next_allowed_seconds = rest;
    let (target, connection) = (database.to_owned(), database.to_owned());
    health.collection(&FleetCollectionEvent { target, connection, next_allowed_seconds, ..event(status) }).unwrap();
}
/// Nothing happens for a while, but the outbox can be read all the time.
pub(in crate::health) fn pass(health: &CollectorHealth, minutes: u64) {
    let earlier = Duration::from_secs(60 * minutes);
    health
        .with(|state| {
            state.started -= earlier;
            state.began_ms -= earlier.as_millis() as i64;
            let State { initialized, last_attempt, room_refused, rests_until, .. } = state;
            for at in [initialized, last_attempt, room_refused, rests_until].into_iter().flatten() {
                *at -= earlier;
            }
            for schedule in state.schedules.values_mut() {
                let Schedule { last_attempt, last_complete, last_answer, last_native_observation, failed_at, .. } =
                    schedule;
                let answers = [last_complete, last_answer, last_native_observation];
                for at in [last_attempt, failed_at].into_iter().chain(answers).flatten() {
                    *at -= earlier;
                }
                for limited in schedule.limited_sources.0.values_mut() {
                    limited.since -= earlier;
                }
                let Schedule { restored_due, rests_until, pause_after_complete, .. } = schedule;
                for at in [restored_due, rests_until, pause_after_complete].into_iter().flatten() {
                    *at -= earlier;
                }
            }
        })
        .unwrap();
}

#[test]
fn the_docs_name_every_reason_and_its_answer() {
    let docs = include_str!("../../../../../docs/collector.md");
    let (_, table) = docs.split_once("| Reason | `/ready` |").expect("the table of reasons");
    let rows = table.lines().skip(2).take_while(|line| line.starts_with('|'));
    let rows = rows.map(|row| {
        let mut cells = row.split('|').map(str::trim).skip(1);
        (cells.next().unwrap().trim_matches('`'), cells.next().unwrap())
    });
    let codes = ReasonCode::ALL.iter().map(|code| (code.word(), if code.blocks() { "503" } else { "200" }));
    assert_eq!(rows.collect::<Vec<_>>(), codes.collect::<Vec<_>>());
    assert!(ReasonCode::ALL.is_sorted_by_key(|code| !code.blocks()), "what answers 503 comes first");
}

#[test]
fn a_fleet_that_stops_after_its_first_round_is_not_ready_as_soon_as_its_fastest_schedule_tells() {
    let health = two_pools();
    for database in ["poll", "catalog"] {
        attempt(&health, database, CollectionStatus::Complete, None);
    }
    is(&health, true, &[], "both were read just now");
    pass(&health, 5);
    is(&health, false, &["reads-stopped"], "nothing was tried for five minutes, although a poll is due every minute");
    attempt(&health, "catalog", CollectionStatus::Complete, None);
    is(&health, true, &["reads-late"], "one schedule is late, but the fleet goes on");
    let (_, lines) = health.readiness().unwrap();
    assert!(lines[0].contains('1') && !lines[0].contains("poll"), "{lines:?}");
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(metrics.contains("culprit_collector_readiness_reason{reason=\"reads-late\",blocking=\"0\"} 1\n"));
    attempt(&health, "poll", CollectionStatus::Incomplete(CollectionStop::SourceUnavailable), None);
    is(&health, true, &["reads-failing"], "a failed attempt is an attempt, but the last complete poll is long ago");
}

#[test]
fn a_list_that_is_too_long_for_one_read_is_named_until_a_read_has_all_of_it() {
    use culprit_model::coverage::{ListedTables, SourcePart};
    let health = two_pools();
    let read = |status, part: Option<ListedTables>| {
        let list = StateSourceCoverage::observed("information_schema.STATISTICS".into(), 900, true);
        let cut_lists = part.map(|part| list.with_part(Some(SourcePart::Tables(part)))).into_iter().collect();
        let (target, connection) = ("catalog".into(), "catalog".into());
        health.collection(&FleetCollectionEvent { target, connection, cut_lists, ..event(status) }).unwrap();
    };
    let first = ListedTables::First { read: 500, of: 1_200, stopped: CollectionStop::TimedOut };
    read(CollectionStatus::Complete, Some(first));
    is(&health, true, &["list-too-long"], "the collector does its work");
    let (_, lines) = health.readiness().unwrap();
    for word in ["catalog", "information_schema.STATISTICS", "500", "1.2K"] {
        assert!(lines[0].contains(word), "{lines:?}");
    }
    read(CollectionStatus::Incomplete(CollectionStop::Pressure), None);
    is(&health, true, &["list-too-long"], "the read that found no capacity says nothing about the list");
    read(CollectionStatus::Complete, None);
    is(&health, true, &[], "it has all of its rows again");
}

#[test]
fn twenty_lists_that_are_too_long_are_named_and_the_metrics_have_the_others() {
    use culprit_model::coverage::{ListedTables, SourcePart};
    let health = two_pools();
    let first = SourcePart::Tables(ListedTables::First { read: 500, of: 900, stopped: CollectionStop::TimedOut });
    let cut = |list| StateSourceCoverage::observed(format!("list-{list}"), 900, true).with_part(Some(first.clone()));
    let cut_lists = (0..23).map(cut).collect();
    let (target, connection) = ("catalog".into(), "catalog".into());
    health
        .collection(&FleetCollectionEvent { target, connection, cut_lists, ..event(CollectionStatus::Complete) })
        .unwrap();
    is(&health, true, &["list-too-long"; 20], "nobody reads more lines than these");
}

/// Its interval says six hours, but a long list is read once a day.
#[test]
fn a_long_list_that_waits_for_its_next_day_is_neither_late_nor_overdue() {
    let health = CollectorHealth::new(&Inventory(&[("list", "pool")]), "alpha").unwrap();
    health.initialized().unwrap();
    health.outbox(&status(0)).unwrap();
    let mut silence = 0;
    health
        .with(|state| silence = state.schedules.values().next().unwrap().maximum_silence.as_secs().div_ceil(60))
        .unwrap();
    let is_overdue = |health: &CollectorHealth| {
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        metrics.lines().any(|line| line.starts_with("culprit_collector_schedule_overdue{") && line.ends_with(" 1"))
    };
    attempt(&health, "list", CollectionStatus::Complete, Some(24 * 60 * 60));
    pass(&health, 24 * 60 - 1);
    is(&health, true, &[], "its next read is due in a minute");
    assert!(!is_overdue(&health));
    pass(&health, 1 + silence);
    assert!(is_overdue(&health));
    attempt(&health, "list", CollectionStatus::Complete, None);
    pass(&health, silence);
    assert!(is_overdue(&health), "the list has become short, so it's read as often as before");
}

/// The password expires, or the rights are gone.
#[test]
fn failing_reads_are_named_and_answer_503_once_no_database_can_be_read() {
    let refused = || CollectionStatus::Incomplete(CollectionStop::SourceUnavailable);
    let health = two_pools();
    for database in ["poll", "catalog"] {
        attempt(&health, database, CollectionStatus::Complete, None);
    }
    attempt(&health, "poll", refused(), Some(900));
    is(&health, true, &[], "one failure can be an accident");
    pass(&health, 5);
    is(&health, true, &["reads-failing"], "the poll has had no complete read for longer than it allows");
    let (_, lines) = health.readiness().unwrap();
    assert!(lines[0].contains("1 of 2") && lines[0].contains("5 min"), "{lines:?}");
    for words in [&["reads-failing"][..], &["reads-failing"], &["reads-failing", "database-unread"]] {
        is(&health, true, words, "the other database has had a complete read not long ago");
        pass(&health, 9);
        attempt(&health, "poll", refused(), Some(900));
        attempt(&health, "catalog", refused(), Some(900));
    }
    let both_unread = ["every-read-failing", "database-unread", "database-unread"];
    is(&health, false, &both_unread, "nothing can be read any more");
    let (_, lines) = health.readiness().unwrap();
    assert!(lines[0].contains("32 min"), "since the last complete read of any database: {lines:?}");
    attempt(&health, "catalog", CollectionStatus::Complete, None);
    is(&health, true, &["reads-failing", "database-unread"], "one of them can be read again");
    attempt(&health, "poll", CollectionStatus::Complete, None);
    is(&health, true, &[], "both can be read again");
}

#[test]
fn a_collector_that_never_had_a_complete_read_counts_from_its_start() {
    let health = two_pools();
    pass(&health, 40);
    for database in ["poll", "catalog"] {
        attempt(&health, database, CollectionStatus::Incomplete(CollectionStop::TimedOut), Some(900));
    }
    let both_unread = ["every-read-failing", "database-unread", "database-unread"];
    is(&health, false, &both_unread, "both have failed since the start");
    health.source_disabled().unwrap();
    is(&health, true, &[], "it only delivers now");
}

#[test]
fn a_database_can_be_read_while_one_of_its_reads_is_refused_idle_or_waits_for_capacity() {
    let two = Inventory(&[("poll", "pool"), ("catalog", "pool")]);
    for stop in [CollectionStop::Pressure, CollectionStop::SourceNotReady, CollectionStop::Cancelled] {
        let health = CollectorHealth::new(&two, "alpha").unwrap();
        health.initialized().unwrap();
        health.outbox(&status(0)).unwrap();
        pass(&health, 20);
        for database in ["poll", "catalog"] {
            attempt(&health, database, CollectionStatus::Incomplete(stop), Some(900));
        }
        // The source that isn't ready has said so itself.
        let unread = if stop == CollectionStop::SourceNotReady { 0 } else { 2 };
        is(&health, true, &["database-unread"; 2][..unread], "{stop:?} is no failure");
    }
    let health = two_pools();
    health
        .with(|state| {
            // Both schedules belong to one database.
            let key = |id: &&(String, String)| id.0 == "catalog";
            let key = state.schedules.keys().find(key).unwrap().clone();
            let catalog = state.schedules.remove(&key).unwrap();
            state.schedules.insert(("poll".into(), "optional".into()), catalog);
        })
        .unwrap();
    pass(&health, 20);
    let (target, schedule) = ("poll".to_owned(), "optional".to_owned());
    let refused = CollectionStatus::Incomplete(CollectionStop::SourceUnavailable);
    let refused = FleetCollectionEvent { target, schedule, connection: "catalog".into(), ..event(refused) };
    attempt(&health, "poll", CollectionStatus::Complete, None);
    health.collection(&refused).unwrap();
    is(&health, true, &[], "its polls are complete");
}

#[test]
fn reads_that_wait_for_room_or_behind_a_hold_do_not_fail() {
    let failed = || CollectionStatus::Incomplete(CollectionStop::StorageFailed);
    let health = two_pools();
    pass(&health, 30);
    for database in ["poll", "catalog"] {
        attempt(&health, database, failed(), None);
    }
    health.outbox_refusal(Some(&OutboxProblem::CapturesFull.error())).unwrap();
    is(&health, true, &["database-unread", "database-unread", "outbox-full"], "nothing has failed");
    let health = two_pools();
    attempt(&health, "poll", CollectionStatus::Incomplete(CollectionStop::CancellationUnconfirmed), None);
    let held = wait("pool", 1, None);
    health.group_wait(&held).unwrap();
    pass(&health, 30);
    attempt(&health, "catalog", CollectionStatus::Complete, None);
    is(&health, true, &["group-held", "database-unread"], "a read that is held hasn't failed");
    health.group_wait(&GroupWait { next: None, ..held }).unwrap();
    is(&health, true, &["database-unread"], "after the hold it gets its next try");
}

#[test]
fn a_rest_that_was_announced_is_not_a_late_read() {
    let refused = CollectionStatus::Incomplete(CollectionStop::SourceUnavailable);
    let health = two_pools();
    attempt(&health, "poll", refused, Some(900));
    pass(&health, 16);
    let why = "the poll waits a quarter of an hour after a failure, and is due since a minute";
    is(&health, true, &["reads-failing", "database-unread"], why);
    pass(&health, 5);
    let stopped = ["reads-stopped", "reads-failing", "database-unread"];
    is(&health, false, &stopped, "but its rest doesn't last forever");
    // A pool at its limit rests as a whole, also when a follow-up met the limit.
    let health = two_pools();
    let mut followup = event(CollectionStatus::Incomplete(CollectionStop::Pressure));
    (followup.target, followup.connection, followup.schedule) = ("poll".into(), "poll".into(), "follow-up".into());
    followup.next_allowed_seconds = Some(900);
    health.collection(&followup).unwrap();
    pass(&health, 16);
    is(&health, true, &["database-unread"], "the poll of the same pool waits too");
}

#[test]
fn a_fleet_that_decided_to_wait_has_stopped_only_when_nothing_happens_after_its_wait() {
    let health = two_pools();
    health.resting(Duration::from_secs(900)).unwrap();
    pass(&health, 16);
    is(&health, true, &["reads-late", "database-unread"], "nothing could start for a quarter of an hour");
    pass(&health, 5);
    is(&health, false, &["reads-stopped", "database-unread"], "its wait is over, and it reads nothing");
}

#[test]
fn a_full_outbox_is_named_and_its_reads_are_not_late() {
    let health = two_pools();
    let full = OutboxProblem::CapturesFull.error();
    pass(&health, 5);
    health.outbox_refusal(Some(&full)).unwrap();
    is(&health, true, &["outbox-full"], "the reads wait for room");
    let (_, lines) = health.readiness().unwrap();
    assert!(lines[0].contains(&full.message), "it names the limit: {lines:?}");
    assert!(!lines[0].contains("outbox discard"), "the archive can make room: {lines:?}");
    let mut held = status(0);
    held.quarantine_rules.unknown = 1;
    health.outbox(&held).unwrap();
    let (_, lines) = health.readiness().unwrap();
    assert!(lines[0].contains("integrity check failed: 1.") && lines[0].contains("outbox discard"), "{lines:?}");
    health.outbox_refusal(None).unwrap();
    is(&health, true, &[], "there is room again, and the reads have their usual time to come");
    pass(&health, 5);
    is(&health, false, &["reads-stopped"], "a fleet that doesn't use the room has stopped");
}

#[test]
fn the_archive_is_behind_once_the_oldest_capture_has_waited_ten_minutes() {
    let health = two_pools();
    for (minutes, words) in [(9, &[][..]), (11, &["archive-behind"][..])] {
        let mut sample = status(0);
        (sample.unarchived, sample.oldest_unarchived_ms) =
            (1, Some(crate::clock::now().timestamp_millis() - minutes * 60_000));
        health.outbox(&sample).unwrap();
        is(&health, true, words, "it takes a failed step more than one try");
    }
    health.with(|state| state.outbox.as_mut().unwrap().updated_at -= MAX_STATUS_AGE + Duration::from_secs(1)).unwrap();
    is(&health, false, &["outbox-unread"], "an old reading says nothing about the archive now");
}

#[test]
fn a_long_outage_of_the_warehouse_is_named_before_an_archive_that_falls_behind() {
    let health = two_pools();
    health.source_disabled().unwrap();
    let mut sample = status(0);
    (sample.unarchived, sample.oldest_unarchived_ms) = (1, Some(crate::clock::now().timestamp_millis() - 900_000));
    health.outbox(&sample).unwrap();
    // Delivery itself holds only a few of them.
    let mut backlog = DeliveryBacklog { pending: 10, ..Default::default() };
    health.backlog("ADX", backlog.clone(), 4_999).unwrap();
    is(&health, true, &["archive-behind"], "a batching window leaves less than that");
    health.backlog("ADX", backlog.clone(), 5_000).unwrap();
    is(&health, true, &["delivery-behind", "archive-behind"], "the archive still takes captures");
    assert!(!health.readiness().unwrap().1[0].contains("waited"), "nobody knows since when");
    backlog.oldest_pending_collection_ms = Some(crate::clock::now().timestamp_millis() - 2 * 3_600_000);
    health.backlog("ADX", backlog, 5_000).unwrap();
    let line = health.readiness().unwrap().1.remove(0);
    assert!(line.contains("5.0K") && line.contains("check ADX") && line.contains("waited 2 h"), "{line}");
}

#[test]
fn the_first_capture_that_delivery_sets_aside_is_named_with_the_command_that_sends_it_again() {
    let health = two_pools();
    health.source_disabled().unwrap();
    health.backlog("ADX", DeliveryBacklog { pending: 1, ..Default::default() }, 1).unwrap();
    is(&health, true, &[], "delivery comes back to the one that waits");
    health.backlog("ADX", DeliveryBacklog { pending: 1, quarantined: 3, ..Default::default() }, 4).unwrap();
    is(&health, true, &["delivery-set-aside"], "nobody else comes back to them");
    let line = health.readiness().unwrap().1.remove(0);
    assert!(line.contains("ADX") && line.contains(": 3.") && line.contains("service send-again"), "{line}");
}

#[test]
fn a_held_group_and_a_diagnosis_that_goes_stale_are_both_named_and_only_the_others_can_be_late() {
    let health = two_pools();
    health.stale_input(Some(StaleInput { moved: None, collected_until_ms: None })).unwrap();
    let held = wait("pool", 1, None);
    health.group_wait(&held).unwrap();
    attempt(&health, "catalog", CollectionStatus::Complete, None);
    pass(&health, 5);
    is(&health, true, &["group-held", "diagnosis-stale"], "the poll belongs to the held group, so it isn't late");
    pass(&health, 40);
    let words = ["reads-stopped", "group-held", "database-unread", "database-unread", "diagnosis-stale"];
    is(&health, false, &words, "the other pool should have been read");
    attempt(&health, "catalog", CollectionStatus::Complete, None);
    health.group_wait(&GroupWait { next: None, ..held }).unwrap();
    is(&health, true, &["database-unread", "diagnosis-stale"], "the poll gets its usual time after the hold");
}

pub(in crate::health) fn changed(connection: &str) -> DatabaseChange {
    let engine = culprit_model::EngineId::from_static("mssql");
    let database = culprit_model::DatabaseIdentity::server(engine, "shop", "db.invalid", 1433, None);
    let found = culprit_model::DatabaseIdentity { incarnation: Some("new".into()), ..database.clone() };
    let (target, connection) = (connection.to_owned(), connection.to_owned());
    let database = culprit_protocol::ChangedDatabase { target, connection, expected: database, found };
    DatabaseChange { database, state: "/state".into() }
}

#[test]
fn a_connection_that_leads_to_another_database_waits_for_a_person_and_is_never_late() {
    let health = two_pools();
    let change = changed("poll");
    health.source_notice(&SourceNotice::Changed(change.clone())).unwrap();
    is(&health, false, &["database-changed"], "only a person can decide");
    let (_, lines) = health.readiness().unwrap();
    for part in ["poll", "shop (db.invalid:1433)", "shop (db.invalid:1433, new)", "accept-database", "/state"] {
        assert!(lines[0].contains(part), "{part}: {lines:?}");
    }
    pass(&health, 5);
    attempt(&health, "catalog", CollectionStatus::Complete, None);
    is(&health, false, &["database-changed"], "nothing reads the poll, so it isn't late");
    health.source_notice(&SourceNotice::Accepted(change)).unwrap();
    is(&health, true, &[], "the poll gets its usual time after the answer");
}

#[test]
fn a_reason_shows_a_name_on_one_line_and_without_the_password_in_it() {
    let health = two_pools();
    let name = "shop password=hunter2\nready";
    health.source_notice(&SourceNotice::Changed(changed(name))).unwrap();
    health.group_wait(&wait(name, 1, None)).unwrap();
    let (_, lines) = health.readiness().unwrap();
    for reason in ["database-changed", "group-held"] {
        let line = lines.iter().find(|line| line.contains(reason)).unwrap().trim_end();
        assert!(line.contains("shop password=") && !line.contains("hunter2") && !line.contains('\n'), "{line}");
    }
}

#[test]
fn a_collector_that_only_delivers_has_no_late_reads_and_names_a_read_that_may_still_run() {
    let health = two_pools();
    pass(&health, 50);
    health.source_disabled().unwrap();
    is(&health, true, &[], "it reads nothing");
    health.outbox(&status(2)).unwrap();
    is(&health, false, &["read-unconfirmed"], "nobody asks the server");
}

#[test]
fn a_collector_that_starts_says_only_that() {
    let health = CollectorHealth::new(&Inventory(&[("poll", "pool")]), "alpha").unwrap();
    is(&health, false, &["starting"], "nobody has read the outbox yet, which is no fault");
    let awaited = ArchiveOutage { awaited: Some("azure-blob:account/archive".into()), ..outage(None) };
    health.archive(Some(&awaited)).unwrap();
    is(&health, false, &["archive-awaited"], "only the archive can confirm that nobody else owns the databases");
    let (_, lines) = health.readiness().unwrap();
    for part in ["No database is watched", "for the archive azure-blob:account/archive,", "has waited 2 min"] {
        assert!(lines[0].contains(part), "{part}: {lines:?}");
    }
    health.initialized().unwrap();
    health.archive(Some(&outage(None))).unwrap();
    is(&health, false, &["outbox-unread", "archive-silent"], "now the outbox should be read");
    health.outbox(&status(0)).unwrap();
    is(&health, true, &["archive-silent"], "a running collector goes on without the archive");
    health.archive(None).unwrap();
    is(&health, true, &[], "it answered");
}

#[test]
fn databases_that_wait_for_their_last_diagnosis_are_counted_and_read_all_the_same() {
    let health = two_pools();
    for database in ["poll", "catalog"] {
        attempt(&health, database, CollectionStatus::Complete, None);
    }
    is(&health, true, &[], "nothing is missing");
    health.returning(1_200).unwrap();
    is(&health, true, &["diagnosis-returning"], "they are read");
    let (_, lines) = health.readiness().unwrap();
    assert!(lines[0].contains("from the archive: 1.2K."), "{lines:?}");
    health.returning(0).unwrap();
    is(&health, true, &[], "everything is back");
}

/// The archive is fine, so an operator who looks there finds nothing.
#[test]
fn a_failed_sign_in_is_named_with_its_reason_and_not_as_a_silent_store() {
    let health = CollectorHealth::new(&Inventory(&[("poll", "pool")]), "alpha").unwrap();
    let says = |word: &str, what: &str| {
        let (_, lines) = health.readiness().unwrap();
        let line = lines.iter().find(|line| line.starts_with(word)).unwrap_or_else(|| panic!("no {word}: {lines:?}"));
        assert!(line.contains(what) && line.ends_with("no token\n") && !line.contains("answer"), "{line}");
    };
    let signed_out = outage(Some("no token"));
    health.archive(Some(&ArchiveOutage { awaited: Some("archive".into()), ..signed_out.clone() })).unwrap();
    is(&health, false, &["archive-awaited"], "another collector could own the databases");
    says("archive-awaited: ", "can't sign in to the archive");
    health.initialized().unwrap();
    health.archive(Some(&signed_out)).unwrap();
    health.outbox(&status(0)).unwrap();
    is(&health, true, &["archive-silent"], "reads go on");
    says("archive-silent: ", "can't sign in to the archive");
    health.archive(None).unwrap();
    health.warehouse_sign_in("ADX", Some("no token".into())).unwrap();
    is(&health, true, &["warehouse-sign-in"], "the archive takes everything");
    says("warehouse-sign-in: ", "can't sign in to ADX");
    health.warehouse_sign_in("ADX", None).unwrap();
    is(&health, true, &[], "it answered");
}

#[test]
fn a_failed_piece_is_named_and_only_a_stage_in_which_all_fail_makes_the_collector_unready() {
    use crate::failing::{Failed, Failing, Stage};
    let health = two_pools();
    for database in ["poll", "catalog"] {
        attempt(&health, database, CollectionStatus::Complete, None);
    }
    let now = crate::clock::now().timestamp_millis();
    let damaged = || locate_error!(OutboxProblem::Integrity.error(), "outbox.test.damaged");
    let (mut outbox, mut delivery) = (Failing::default(), Failing::default());
    let show = |outbox: &Failing, delivery: &Failing| {
        health.failing([outbox.clone(), Failing::default(), delivery.clone()], now).unwrap();
        let (_, lines) = health.readiness().unwrap();
        (lines, String::from_utf8(health.reply().unwrap().metrics).unwrap())
    };
    let (_, metrics) = show(&outbox, &delivery);
    is(&health, true, &[], "nothing failed");
    assert!(metrics.contains("culprit_collector_work_resting{stage=\"analysis\"} 0\n"), "a zero is a statement");

    let final_one = Failed { is_final: true, ..Failed::new(Stage::Analysis, "older-sample") };
    outbox.failed(final_one, &damaged(), now);
    let (lines, _) = show(&outbox, &delivery);
    assert!(lines[0].contains("older-sample") && lines[0].contains("1 given up today"), "{lines:?}");
    outbox.failed(Failed::new(Stage::Analysis, "sample"), &damaged(), now);
    let (lines, metrics) = show(&outbox, &delivery);
    is(&health, true, &["work-failing"], "everything else goes on");
    assert!(lines[0].contains("`analysis`: 1 to be tried again, 1 given up today"), "{lines:?}");
    assert!(lines[0].contains("sample, at outbox.test.damaged") && !lines[0].contains("older"), "{lines:?}");
    for line in
        ["resting{stage=\"analysis\"} 1", "given_up_total{stage=\"analysis\"} 1", "broken{stage=\"analysis\"} 0"]
    {
        assert!(metrics.contains(&format!("culprit_collector_work_{line}\n")), "{line}");
    }

    for range in ["a", "b", "c"] {
        delivery.failed(Failed::new(Stage::Delivery, range), &damaged(), now);
    }
    let (lines, metrics) = show(&outbox, &delivery);
    is(&health, false, &["work-broken", "work-failing"], "nothing can be delivered");
    assert!(lines[0].contains("`delivery`") && lines[0].contains("outbox.test.damaged"), "{lines:?}");
    assert!(metrics.contains("culprit_collector_work_broken{stage=\"delivery\"} 1\n"));
}

#[test]
fn many_starts_within_an_hour_are_named_with_the_end_of_the_last_run() {
    use crate::{
        ending::Ended,
        runs::{End, EndReason},
    };
    let health = two_pools();
    for database in ["poll", "catalog"] {
        attempt(&health, database, CollectionStatus::Complete, None);
    }
    let now = health.began_ms().unwrap();
    assert!(crate::clock::now().timestamp_millis().abs_diff(now) < 60_000);
    let lost = || locate_error!(DeliveryProblem::Fenced.error(), "runs.test.lost");
    let other = || locate_error!(OutboxProblem::Storage.error(), "runs.test.other");
    let end = |ended| Some(End::of(&Err::<(), _>(ended)));
    for (end, says) in [
        (Some(End::of(&Ok::<_, Ended>(()))), "stopped from outside"),
        (end(Ended::at_start(lost())), "another collector had taken over, at runs.test.lost"),
        (end(Ended::unrecorded(other())), "couldn't record its work any more, at runs.test.other"),
        (end(Ended::unconfirmed(other())), "still run on a server, at runs.test.other"),
        (end(Ended::at_start(other())), "failed at runs.test.other, before the collector was ready"),
        (Some(End { reason: EndReason::StartUnfinished, rule: None }), "ended before it was ready"),
        (None, "without a reason"),
    ] {
        let mut runs = Runs::default();
        for start in 0..4 {
            health.runs(runs.clone()).unwrap();
            is(&health, true, &[], "a few starts can be on purpose");
            runs.starts(now - 3 + start);
            runs.runs();
            if let Some(end) = end.clone().filter(|_| start < 3) {
                runs.ends(end);
            }
        }
        health.runs(runs).unwrap();
        let (ready, lines) = health.readiness().unwrap();
        assert!(ready && lines.len() == 1 && lines[0].starts_with("restarts-often: "), "{lines:?}");
        assert!(lines[0].contains("4 times") && lines[0].contains(says), "{lines:?}");
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        assert!(metrics.contains("culprit_collector_starts_within_an_hour 4\n"));
        let reason = end.map_or("unknown", |end| end.reason.word());
        assert!(metrics.contains(&format!("culprit_collector_last_end{{reason=\"{reason}\"}} 1\n")));
    }
}
