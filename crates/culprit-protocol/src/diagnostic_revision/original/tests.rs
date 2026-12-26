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
        declared: 1,
        healthy: HashMap::new(),
        undecided: HashSet::new(),
        cleared_source: None,
        server_started_at: None,
    }
}

fn proof(read: &RecoveryInventory, open: &HistoryOf<Episode>) -> Option<DiagnosticRecoveryProof> {
    read.proof(&evidence("later").capture_ref(), &open.scope, open, |_| None)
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
