//! Which maintenance a read shows, whom it blocks and what the read couldn't tell.
use super::*;
use crate::views::activity_fixture::{Point, frame, owner, quiet, replaced, request, running, source, waiting};
use culprit_model::dialect::StatementMaintenance;
use culprit_protocol::SourcePartition;

fn rebuild(mut point: Point) -> Point {
    point.statement_maintenance = Some(StatementMaintenance::Maintenance { kind: MaintenanceKind::IndexRebuild });
    point
}

fn told(rows: &[Point]) -> MaintenanceReport {
    explain(&frame(&source(rows.len()), rows, true), rows).unwrap()
}

/// The first maintenance: its direction, how many it holds up, and what is uncertain about that.
fn first(rows: &[Point]) -> (MaintenanceDirection, u32, Vec<MaintenanceRelationIssue>) {
    let entry = told(rows).entries.remove(0);
    (entry.direction, entry.affected_count, entry.issues)
}

use MaintenanceDirection::{BlockingSession, Both, Unlinked, Waiting};
use MaintenanceRelationIssue::{
    MultipleOwnerRequests, NativeScopeUnqualified, ReferencesLimited, SessionOwnershipOnly, WaitOwnerUnavailable,
};

#[test]
fn maintenance_blocks_waits_or_does_both() {
    let blocked = || waiting(running("9"), vec![owner("1")]);
    assert_eq!(first(&[rebuild(running("1")), running("9")]), (Unlinked, 0, vec![]));
    assert_eq!(first(&[rebuild(running("1")), blocked()]), (BlockingSession, 1, vec![SessionOwnershipOnly]));
    let waits = rebuild(waiting(running("1"), vec![owner("5")]));
    assert_eq!(first(&[waits.clone(), running("5")]), (Waiting, 0, vec![]));
    assert_eq!(first(&[waits.clone(), running("5"), blocked()]), (Both, 1, vec![SessionOwnershipOnly]));
    let verify = |rows: &[Point]| told(rows).entries[0].verify.clone();
    assert_ne!(verify(&[waits.clone(), running("5"), blocked()]), verify(&[waits, running("5")]));
}

/// Only a request that waits for a lock right now, held by a session that is still the same one, is held up.
#[test]
fn a_wait_is_linked_only_to_the_session_that_still_holds_the_lock() {
    let held_up = |maintenance: Point, waiter: Point| first(&[maintenance, waiter]).1;
    let waiter = || waiting(running("9"), vec![owner("1")]);
    assert_eq!(held_up(rebuild(running("1")), waiter()), 1);
    assert_eq!(held_up(rebuild(replaced(running("1"))), waiter()), 0);
    assert_eq!(held_up(rebuild(running("1")), replaced(waiter())), 0);
    let not_locked = Point { waiting_on_lock: Some(false), ..waiter() };
    assert_eq!(held_up(rebuild(running("1")), not_locked), 0);
    let unknown = Point { blocking_status: ActivityBlockingStatus::Unknown, ..waiter() };
    assert_eq!(held_up(rebuild(running("1")), unknown), 0);
    let idle = Point { waiting_on_lock: Some(true), wait: waiter().wait, ..quiet("9") };
    assert_eq!(held_up(rebuild(running("1")), idle), 0);
    let itself = rebuild(waiting(running("1"), vec![owner("1")]));
    assert_eq!(first(&[itself]).1, 0);
}

/// A session that runs several requests at once can hold the lock for any of them.
#[test]
fn another_request_of_the_session_may_be_the_one_that_blocks() {
    let rows = [rebuild(running("1")), request("1", "1"), waiting(running("9"), vec![owner("1")])];
    let entry = told(&rows).entries.remove(0);
    assert_eq!((entry.competing_request_count, entry.issues), (1, vec![SessionOwnershipOnly, MultipleOwnerRequests]));
    assert!(entry.explanation.contains(&t!("view.maintenance.entry.competing", count = "1".to_owned())));
    let alone = told(&rows[..1]).entries.remove(0);
    assert_eq!(alone.competing_request_count, 0);
    assert!(!alone.explanation.contains(&t!("view.maintenance.entry.competing", count = "0".to_owned())));
}

#[test]
fn a_wait_without_a_known_owner_says_so() {
    let waits = |owners| first(&[rebuild(waiting(running("1"), owners)), running("5")]).2;
    assert_eq!(waits(vec![owner("5")]), []);
    assert_eq!(waits(vec![]), [WaitOwnerUnavailable]);
    assert_eq!(waits(vec![owner("7")]), [WaitOwnerUnavailable], "nobody saw that session");
}

#[test]
fn a_long_list_is_shortened_and_still_counted() {
    const LIMIT: usize = MAX_MAINTENANCE_REFERENCES_PER_ENTRY;
    let held_up = |count: usize| {
        let waiters = (0..count).map(|at| waiting(running(&format!("w{at}")), vec![owner("1")]));
        let entry = told(&std::iter::once(rebuild(running("1"))).chain(waiters).collect::<Vec<_>>()).entries.remove(0);
        (entry.affected.len(), entry.affected_count as usize, entry.issues.contains(&ReferencesLimited))
    };
    assert_eq!([held_up(LIMIT), held_up(LIMIT + 1)], [(LIMIT, LIMIT, false), (LIMIT, LIMIT + 1, true)]);
    let competing = |count: usize| {
        let peers = (1..=count).map(|at| request("1", &at.to_string()));
        let entry = told(&std::iter::once(rebuild(running("1"))).chain(peers).collect::<Vec<_>>()).entries.remove(0);
        (entry.competing_requests.len(), entry.issues.contains(&ReferencesLimited))
    };
    assert_eq!([competing(LIMIT), competing(LIMIT + 1)], [(LIMIT, false), (LIMIT, true)]);

    let entries = |count: usize| {
        let rows: Vec<_> = (0..count).map(|at| rebuild(running(&at.to_string()))).collect();
        let report = told(&rows);
        let said = report.limitations.contains(&t!(
            "view.maintenance.limit.entries",
            count = format::digits(MAX_MAINTENANCE_ENTRIES.to_string())
        ));
        (report.entries.len(), report.maintenance_observations as usize, said)
    };
    const ENTRIES: usize = MAX_MAINTENANCE_ENTRIES;
    assert_eq!(entries(ENTRIES), (ENTRIES, ENTRIES, false));
    assert_eq!(entries(ENTRIES + 1), (ENTRIES, ENTRIES + 1, true));
}

/// A statement nobody could read might be maintenance too. A session without a request runs none.
#[test]
fn a_request_with_an_unknown_statement_is_counted() {
    let unknown = Point { statement_maintenance: None, ..running("1") };
    let report = told(&[unknown, quiet("2"), running("3")]);
    let said = |count: &str| t!("view.maintenance.limit.classification", count = count.to_owned());
    assert_eq!(report.unclassified_requests, 1);
    assert!(report.limitations.contains(&said("1")));
    let report = told(&[quiet("2"), running("3")]);
    assert_eq!(report.unclassified_requests, 0);
    assert!(!report.limitations.contains(&said("0")));
}

#[test]
fn a_report_says_what_the_read_missed() {
    let rows = [rebuild(running("1")), waiting(running("9"), vec![owner("1")])];
    let whole = told(&rows).limitations;
    let without = |change: fn(&mut crate::views::activity_fixture::Source), complete: bool| {
        let mut source = source(rows.len());
        change(&mut source);
        let report = explain(&frame(&source, &rows, complete), &rows).unwrap();
        let added: Vec<_> = report.limitations.iter().filter(|said| !whole.contains(said)).cloned().collect();
        (added, report.entries[0].issues.clone(), report.entries[0].affected_count)
    };
    assert_eq!(without(|_| {}, false).0, [t!("view.maintenance.limit.read")]);
    let (added, issues, affected) =
        without(|source| source.partition = SourcePartition::InstanceLocal { member: None, epoch: None }, true);
    assert_eq!((added, affected), (vec![t!("view.maintenance.limit.scope")], 0));
    assert_eq!(issues, [NativeScopeUnqualified]);
    let partial = without(
        |source| {
            source.snapshot.coverage.state = SourceState::Partial;
            source.snapshot.coverage.complete_scope = false;
        },
        true,
    );
    assert_eq!(partial.0, [t!("view.maintenance.limit.partial")]);
}
