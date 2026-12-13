use super::*;
use culprit_model::{CaptureRevision, error::ErrorDetail};

#[derive(Debug, PartialEq)]
struct Sample(Option<CaptureIdentity>, u32);

impl RecordedCapture for Sample {
    fn capture_identity(&self) -> Option<&CaptureIdentity> {
        self.0.as_ref()
    }
}

fn captured(sequence: &str, value: u32) -> Sample {
    Sample(
        Some(CaptureIdentity {
            observation_id: "same-observation".into(),
            revision: Some(CaptureRevision {
                outbox_id: "one-outbox".into(),
                owner_epoch: "first-epoch".into(),
                sequence: sequence.into(),
            }),
        }),
        value,
    )
}

#[test]
fn one_conflict_withdraws_all_copies_of_its_revision_in_first_seen_order() {
    let source =
        [captured("2", 7), Sample(None, 0), captured("1", 7), captured("2", 8), captured("2", 7), Sample(None, 0)];
    let history = CaptureHistory::classify(&source);
    let entries = history.into_entries();
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[0].as_ref().unwrap_err().detail, Some(ErrorDetail::Delivery(DeliveryProblem::Conflict)));
    for (entry, expected) in entries[1..].iter().zip([1, 2, 5]) {
        assert!(std::ptr::eq(*entry.as_ref().unwrap(), &source[expected]));
    }
}

#[test]
fn capacity_counts_stored_rows_and_never_excuses_a_conflict() {
    let source = [captured("1", 2), captured("1", 2), Sample(None, 0)];
    let history = CaptureHistory::classify(&source);
    let full = source.len();
    assert!(!history.requires_append(&captured("1", 2), full).unwrap());
    assert_eq!(
        history.requires_append(&captured("1", 3), full).unwrap_err().detail,
        Some(ErrorDetail::Delivery(DeliveryProblem::Conflict))
    );
    assert_eq!(
        history.requires_append(&captured("2", 3), full).unwrap_err().detail,
        CollectionStop::RowLimit.error().detail
    );
    assert!(history.requires_append(&captured("2", 3), full + 1).unwrap());
    assert!(history.requires_append(&Sample(None, 0), full + 1).is_err());
}
