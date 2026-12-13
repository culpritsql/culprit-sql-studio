use super::*;
use culprit_model::{CaptureRevision, error::ErrorDetail};

#[derive(Debug, PartialEq)]
struct Sample(CaptureIdentity, u32);

impl OperationalReceipt for Sample {
    type NativeDataset = ();

    fn capture_identity(&self) -> &CaptureIdentity {
        &self.0
    }

    fn is_valid(&self) -> bool {
        self.1 != 0
    }

    fn snapshot(&self) -> Option<&StateSnapshotDescription<DatasetFields<Self::NativeDataset>>> {
        None
    }
}

fn original(sequence: &str, value: u32) -> Box<Sample> {
    Box::new(Sample(
        CaptureIdentity {
            observation_id: "same-observation".into(),
            revision: Some(CaptureRevision {
                outbox_id: "one-outbox".into(),
                owner_epoch: "first-epoch".into(),
                sequence: sequence.into(),
            }),
        },
        value,
    ))
}

fn captured(sequence: &str, value: u32) -> RecordedRead<Sample> {
    RecordedRead::Captured { read: original(sequence, value) }
}

fn unavailable() -> RecordedRead<Sample> {
    RecordedRead::Unavailable { reason: CollectionStop::SourceUnavailable.message() }
}

#[test]
fn one_conflict_withdraws_all_copies_of_its_revision_in_first_seen_order() {
    let source = [captured("2", 7), unavailable(), captured("1", 7), captured("2", 8), captured("2", 7), unavailable()];
    let entries = RecordedRead::replay(&source);
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[0].as_ref().unwrap_err().detail, Some(ErrorDetail::Delivery(DeliveryProblem::Conflict)));
    for (entry, expected) in entries[1..].iter().zip([1, 2, 5]) {
        assert!(std::ptr::eq(*entry.as_ref().unwrap(), &source[expected]));
    }
}

#[test]
fn capacity_counts_stored_rows_and_never_excuses_a_conflict() {
    let source = [captured("1", 2), captured("1", 2), unavailable()];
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
    assert!(history.requires_append(&unavailable(), full + 1).is_err());
}

#[test]
fn append_requires_a_valid_original_and_withdrawal_clears_its_receipt() {
    let mut records = vec![captured("1", 1)];
    let error = RecordedRead::append(&mut records, original("2", 0)).unwrap_err();
    assert_eq!(error.detail, CollectionStop::InvalidPage.error().detail);
    assert_eq!(records, [captured("1", 1)]);
    records[0].withhold_for_sharing(CollectionStop::SourceUnavailable.message());
    assert_eq!(records, [unavailable()]);
    RecordedRead::append(&mut records, original("1", 1)).unwrap();
    RecordedRead::append(&mut records, original("1", 1)).unwrap();
    assert_eq!(records, [unavailable(), captured("1", 1)]);
}

#[test]
fn recorded_reads_require_exactly_one_original_or_withdrawal() {
    let mut read = RecordedRead::Captured { read: Box::new(27_u32) };
    let original = serde_json::json!({"kind":"captured", "read":27});
    assert_eq!(serde_json::to_value(&read).unwrap(), original);
    assert_eq!(serde_json::from_value::<RecordedRead<u32>>(original).unwrap(), read);

    let reason = CollectionStop::SourceUnavailable.message();
    read.withhold_for_sharing(reason.clone());
    let withdrawn = serde_json::json!({"kind":"unavailable", "reason":reason});
    assert_eq!(serde_json::to_value(&read).unwrap(), withdrawn);
    assert_eq!(serde_json::from_value::<RecordedRead<u32>>(withdrawn).unwrap(), read);
    for invalid in [
        serde_json::json!({"kind":"captured"}),
        serde_json::json!({"kind":"captured", "read":27, "reason":reason}),
        serde_json::json!({"kind":"unavailable", "read":27, "reason":reason}),
        serde_json::json!({"kind":"unavailable"}),
    ] {
        assert!(serde_json::from_value::<RecordedRead<u32>>(invalid).is_err());
    }
}
