use super::*;
use crate::health::tests::{Inventory, event, status, wait};
use culprit_model::error_detail::OutboxProblem;

/// Whether the collector is ready, and the word of each line.
pub fn reasons(health: &CollectorHealth) -> (bool, Vec<String>) {
    let (ready, lines) = health.readiness().unwrap();
    let word = |line: &String| line.split_once(": ").unwrap().0.to_owned();
    (ready, lines.iter().map(word).collect())
}
fn is(health: &CollectorHealth, ready: bool, words: &[&str], why: &str) {
    assert_eq!(reasons(health), (ready, words.iter().map(|word| (*word).to_owned()).collect()), "{why}");
}

/// A poll every minute in one pool, and a catalog every ten minutes in another.
fn two_pools() -> CollectorHealth {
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
fn attempt(health: &CollectorHealth, database: &str, status: CollectionStatus, rest: Option<u32>) {
    let next_allowed_seconds = rest;
    let (target, connection) = (database.to_owned(), database.to_owned());
    health.collection(&FleetCollectionEvent { target, connection, next_allowed_seconds, ..event(status) }).unwrap();
}
/// Nothing happens for a while, but the outbox can be read all the time.
fn pass(health: &CollectorHealth, minutes: u64) {
    let earlier = Duration::from_secs(60 * minutes);
    health
        .with(|state| {
            state.started -= earlier;
            for at in [&mut state.last_attempt, &mut state.room_refused, &mut state.rests_until].into_iter().flatten() {
                *at -= earlier;
            }
            for (at, _) in state.undelivered.iter_mut().flat_map(|undelivered| &mut undelivered.earlier) {
                *at -= earlier;
            }
            for schedule in state.schedules.values_mut() {
                let Schedule { last_attempt, restored_due, rests_until, .. } = schedule;
                for at in [last_attempt, restored_due, rests_until].into_iter().flatten() {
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
    is(&health, true, &[], "a failed attempt is an attempt");
}

#[test]
fn a_rest_that_was_announced_is_not_a_late_read() {
    let refused = CollectionStatus::Incomplete(CollectionStop::SourceUnavailable);
    let health = two_pools();
    attempt(&health, "poll", refused, Some(900));
    pass(&health, 16);
    is(&health, true, &[], "the poll waits a quarter of an hour after a failure, and is due since a minute");
    pass(&health, 5);
    is(&health, false, &["reads-stopped"], "but its rest doesn't last forever");
    // A pool at its limit rests as a whole, also when a follow-up met the limit.
    let health = two_pools();
    let mut followup = event(CollectionStatus::Incomplete(CollectionStop::Pressure));
    (followup.target, followup.connection, followup.schedule) = ("poll".into(), "poll".into(), "follow-up".into());
    followup.next_allowed_seconds = Some(900);
    health.collection(&followup).unwrap();
    pass(&health, 16);
    is(&health, true, &[], "the poll of the same pool waits too");
}

#[test]
fn a_fleet_that_decided_to_wait_has_stopped_only_when_nothing_happens_after_its_wait() {
    let health = two_pools();
    health.resting(Duration::from_secs(900)).unwrap();
    pass(&health, 16);
    is(&health, true, &["reads-late"], "nothing could start for a quarter of an hour");
    pass(&health, 5);
    is(&health, false, &["reads-stopped"], "its wait is over, and it reads nothing");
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

/// One line about the captures that ADX doesn't have, the oldest for two hours.
fn undelivered(health: &CollectorHealth, pending: u32, quarantined: u32) -> Option<String> {
    let oldest_pending_collection_ms = Some(crate::clock::now().timestamp_millis() - 2 * 3_600_000);
    let backlog = DeliveryBacklog { pending, quarantined, oldest_pending_collection_ms, ..Default::default() };
    health.backlog("ADX", backlog).unwrap();
    health.readiness().unwrap().1.into_iter().find(|line| line.starts_with("delivery-behind: "))
}

#[test]
fn a_long_outage_of_the_warehouse_is_named_with_the_time_that_its_growth_leaves() {
    let health = two_pools();
    health.source_disabled().unwrap();
    assert_eq!(undelivered(&health, 4_999, 0), None);
    let line = undelivered(&health, 4_000, 1_000).unwrap();
    assert!(line.contains("5.0K") && line.contains("20K") && line.contains("waited 2 h"), "{line}");
    assert!(line.contains("ADX") && line.contains("isn't known yet"), "nobody has seen it grow: {line}");
    let health = two_pools();
    health.source_disabled().unwrap();
    undelivered(&health, 5_000, 0);
    pass(&health, 30);
    let line = undelivered(&health, 8_000, 0).unwrap();
    assert!(line.contains("the last 30 min") && line.contains("in about 2 h."), "3,000 in half an hour: {line}");
    pass(&health, 5);
    let line = undelivered(&health, 7_000, 0).unwrap();
    assert!(line.contains("isn't growing") && !line.contains("about"), "ADX takes them again: {line}");
    is(&health, true, &["delivery-behind"], "the archive still takes captures");
}

#[test]
fn a_full_list_points_at_the_warehouse_beside_the_archive_that_falls_behind() {
    let health = two_pools();
    health.source_disabled().unwrap();
    let mut sample = status(0);
    (sample.unarchived, sample.oldest_unarchived_ms) = (1, Some(crate::clock::now().timestamp_millis() - 900_000));
    health.outbox(&sample).unwrap();
    let line = undelivered(&health, 20_000, 0).unwrap();
    assert!(line.contains("Check ADX, not the archive.") && !line.contains("about"), "{line}");
    is(&health, true, &["delivery-behind", "archive-behind"], "the cause comes first");
    health.backlog("ADX", DeliveryBacklog { quarantined: 20_000, ..Default::default() }).unwrap();
    is(&health, true, &["delivery-behind", "archive-behind"], "ranges that were set aside fill the list too");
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
    is(&health, false, &["reads-stopped", "group-held", "diagnosis-stale"], "the other pool should have been read");
    attempt(&health, "catalog", CollectionStatus::Complete, None);
    health.group_wait(&GroupWait { next: None, ..held }).unwrap();
    is(&health, true, &["diagnosis-stale"], "the poll gets its usual time after the hold");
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
    health.archive(Some(Duration::from_secs(90))).unwrap();
    is(&health, false, &["archive-awaited"], "only the archive can confirm that nobody else owns the databases");
    health.initialized().unwrap();
    is(&health, false, &["outbox-unread", "archive-silent"], "now the outbox should be read");
    health.outbox(&status(0)).unwrap();
    is(&health, true, &["archive-silent"], "a running collector goes on without the archive");
    health.archive(None).unwrap();
    is(&health, true, &[], "it answered");
}
