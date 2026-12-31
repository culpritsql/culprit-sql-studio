//! When a read shows that a state is over that it lists for as long as it lasts.
use super::*;
use crate::{
    diagnostic_revision::HistoryOf,
    source_read::tests::{
        at,
        episode::{Episode, Signal, TASK, evidence},
        incident,
    },
};

/// Everything that the server had of this kind, read between these two minutes.
fn read(from: u32, until: u32) -> RecoveryInventory {
    RecoveryInventory {
        from: at(from),
        until: at(until),
        complete: [("waits".to_owned(), SourceState::Collected)].into(),
        partial: BTreeMap::new(),
        read_back_to: BTreeMap::new(),
        declared: 1,
        healthy: HashMap::new(),
        troubled: HashSet::new(),
        undecided: HashSet::new(),
        cleared_source: None,
        server_started_at: None,
    }
}

fn proof(read: &RecoveryInventory, open: &HistoryOf<Episode>) -> Option<DiagnosticRecoveryProof> {
    read.proof(&evidence("later").capture_ref(), &open.scope, open, |_| None, None)
}

#[test]
fn a_listed_state_is_over_if_its_row_says_so_or_a_complete_read_has_no_row_of_it() {
    let open = incident(Signal::Listed);
    let gone = read(5, 6);
    assert!(matches!(proof(&gone, &open), Some(DiagnosticRecoveryProof::CompleteScope { .. })));

    let mut healthy = read(5, 6);
    healthy.healthy.insert(TASK.clone(), evidence("later"));
    assert!(matches!(proof(&healthy, &open), Some(DiagnosticRecoveryProof::ObservedHealthySubject { .. })));
}

#[test]
fn a_later_read_can_confirm_a_row_only_if_this_one_shows_everything_that_its_source_has() {
    let task = |source: &str| NativeRecordIdentity::Operational { source: source.into(), key: "a".repeat(64) };
    let channel = |source: &str| NativeRecordIdentity::Replication { source: source.into(), key: "a".repeat(64) };
    let whole = OriginalAcquisition::Snapshot(read(5, 6));
    assert_eq!([task("waits"), channel("waits")].map(|row| whole.whole_source_of(&row).is_some()), [true; 2]);
    assert_eq!([task("jobs"), channel("jobs")].map(|row| whole.whole_source_of(&row).is_some()), [false; 2]);
    let partial = RecoveryInventory { complete: BTreeMap::new(), ..read(5, 6) };
    assert_eq!(OriginalAcquisition::Snapshot(partial).whole_source_of(&task("waits")), None);
    assert_eq!(OriginalAcquisition::Point(Some(at(6))).whole_source_of(&task("waits")), None, "it lists nothing");
}

#[test]
fn a_read_that_cannot_tell_ends_no_listed_state() {
    let open = incident(Signal::Listed);
    let mut undecided = read(5, 6);
    undecided.undecided.insert(TASK.clone());
    assert!(proof(&undecided, &open).is_none(), "its row is still there and lacks the number");

    let partial = RecoveryInventory { complete: BTreeMap::new(), ..read(5, 6) };
    assert!(proof(&partial, &open).is_none(), "the rest of the list could have it");
    let other = RecoveryInventory { complete: [("jobs".to_owned(), SourceState::Collected)].into(), ..read(5, 6) };
    assert!(proof(&other, &open).is_none());

    let mut seen_since = open.clone();
    seen_since.last_seen_at = at(7);
    assert!(proof(&read(5, 6), &seen_since).is_none(), "an older read came later");
    seen_since.last_seen_at = at(5);
    assert!(proof(&read(4, 6), &seen_since).is_none(), "it could have looked before that");
}

/// The login may not read one sequence. That says nothing about another one, whose row shows that it's all right again.
#[test]
fn a_healthy_row_ends_its_incident_whatever_the_read_left_out_beside_it() {
    let right = ReadLacks::Right { right: culprit_model::coverage::MissingRight::NotKnown };
    for lacks in [ReadLacks::Part, right] {
        let mut healthy = read(5, 6);
        healthy.complete.clear();
        healthy.partial.insert("waits".to_owned(), lacks);
        assert!(proof(&healthy, &incident(Signal::Listed)).is_none(), "the row could be what it left out");
        healthy.healthy.insert(TASK.clone(), evidence("later"));
        let ended = proof(&healthy, &incident(Signal::Listed));
        assert!(matches!(ended, Some(DiagnosticRecoveryProof::ObservedHealthySubject { .. })), "{ended:?}");
        let mut seen_since = incident(Signal::Listed);
        seen_since.last_seen_at = at(7);
        assert!(proof(&healthy, &seen_since).is_none(), "an older read came later");
    }
}

/// A statement that got slower: each read only has a running total, and the row can be another one the next time.
#[test]
fn what_only_two_reads_show_is_over_when_two_later_ones_show_it() {
    let open = incident(Signal::Compared);
    let rows = Comparison { observation: evidence("later"), compared_with: evidence("before") };
    let compared = |read: &RecoveryInventory, open: &HistoryOf<Episode>, improved| {
        read.proof(&evidence("later").capture_ref(), &open.scope, open, |_| None, improved)
    };
    let proof = compared(&read(5, 6), &open, Some(&rows)).expect("both reads together");
    assert_eq!(proof.compared_with(), Some(&rows.compared_with));

    let mut healthy = read(5, 6);
    healthy.healthy.insert(TASK.clone(), evidence("later"));
    assert_eq!(compared(&healthy, &open, None), None, "one read by itself proves nothing");
    let cut = RecoveryInventory { complete: BTreeMap::new(), ..read(5, 6) };
    assert!(
        compared(&cut, &open, Some(&rows)).is_some(),
        "rows that a read had no room for change nothing about this one"
    );

    let mut seen_since = open.clone();
    seen_since.last_seen_at = at(7);
    assert_eq!(compared(&read(5, 6), &seen_since, Some(&rows)), None, "an older read came later");
    assert_eq!(compared(&read(5, 6), &incident(Signal::Waits), Some(&rows)), None, "nobody compares this one");
}

/// Why a read can't show the end of an incident that it doesn't show. The read has everything unless a test says less.
#[test]
fn a_read_says_what_it_lacks_only_if_it_looked_for_the_trouble() {
    let lacks =
        |read: &RecoveryInventory, open: &HistoryOf<Episode>, is_compared| read.lacks(&open.scope, open, is_compared);
    let waits = incident(Signal::Waits);
    assert_eq!(lacks(&read(5, 6), &waits, false), Some(ReadLacks::Row), "its engine doesn't take that for the end");
    let mut undecided = read(5, 6);
    undecided.undecided.insert(TASK.clone());
    assert_eq!(lacks(&undecided, &waits, false), None, "its row is still there");
    let mut troubled = read(5, 6);
    troubled.troubled.insert(TASK.clone());
    assert_eq!(lacks(&troubled, &waits, false), None, "its row shows another trouble");

    let right = ReadLacks::Right { right: culprit_model::coverage::MissingRight::NotKnown };
    for why in [ReadLacks::Part, right] {
        let partial = [("waits".to_owned(), why.clone())].into();
        let part = RecoveryInventory { complete: BTreeMap::new(), partial, ..read(5, 6) };
        assert_eq!(lacks(&part, &waits, false), Some(why.clone()));
        assert_eq!(lacks(&part, &incident(Signal::Listed), false), Some(why));
    }
    let failed = RecoveryInventory { complete: BTreeMap::new(), ..read(5, 6) };
    assert_eq!(lacks(&failed, &waits, false), None, "it didn't look");
    assert_eq!(lacks(&read(5, 6), &incident(Signal::Listed), false), None, "that proves the end");

    let compared = incident(Signal::Compared);
    assert_eq!(lacks(&read(5, 6), &compared, true), Some(ReadLacks::Comparison));
    assert_eq!(lacks(&read(5, 6), &compared, false), None, "the read before is missing, so nobody compared");
    let mut seen_since = waits.clone();
    seen_since.last_seen_at = at(7);
    assert_eq!(lacks(&read(5, 6), &seen_since, false), None, "an older read came later");
}

/// A new member has a name of its own, so the one that failed never comes back.
#[test]
fn whoever_takes_the_place_of_what_failed_ends_its_incident() {
    let [failed, compared] = [Signal::Waits, Signal::Compared].map(|signal| {
        let mut open = incident(signal);
        open.scope.native_epoch = Some("the same process".into());
        open
    });
    let read_with = |healthy: &[&str], source: &str| {
        let row = |name: &&str| NativeRecordIdentity::Operational { source: source.into(), key: (*name).into() };
        let healthy = healthy.iter().map(|name| (row(name), evidence(name))).collect();
        RecoveryInventory { healthy, ..read(5, 6) }
    };
    let is_over = |read: &RecoveryInventory, open| proof(read, open).is_some();
    assert!(!is_over(&read_with(&["second", "third"], "waits"), &failed), "two of three");
    assert!(is_over(&read_with(&["second", "third", "new"], "waits"), &failed));
    assert!(!is_over(&read_with(&["second", "third", "new"], "another source"), &failed));
    assert!(!is_over(&read_with(&["second", "third", "new"], "waits"), &compared));
    let mut partial = read_with(&["second", "third", "new"], "waits");
    partial.complete.clear();
    assert!(!is_over(&partial, &failed), "nobody knows if these are all");
}

/// Otherwise an incident ends by a row of a list that wasn't read, or by one that was read before its trouble was seen last.
#[test]
fn a_healthy_row_proves_the_end_only_with_its_own_time_from_a_read_that_came_later() {
    let open = incident(Signal::Listed);
    let healthy = |from, until| {
        let mut healthy = read(from, until);
        healthy.healthy.insert(TASK.clone(), evidence("later"));
        healthy
    };
    let after = healthy(5, 6);
    let proof = proof(&after, &open).unwrap();
    assert!(after.supports(&open.scope, &open, &proof));

    let not_read = RecoveryInventory { complete: BTreeMap::new(), ..healthy(5, 6) };
    assert!(!not_read.supports(&open.scope, &open, &proof), "nobody read the list");
    assert!(!healthy(5, 7).supports(&open.scope, &open, &proof), "the row is of another moment");
    let mut seen_since = open.clone();
    seen_since.last_seen_at = at(5);
    assert!(!healthy(4, 6).supports(&seen_since.scope, &seen_since, &proof), "it could have looked before that");
}
