use super::*;
use culprit_model::{CaptureRevision, error::ErrorDetail};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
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

fn interpreted(original: &RecordedRead<Sample>) -> Result<usize> {
    match original {
        RecordedRead::Captured { read } if read.is_valid() => Ok(1),
        _ => Ok(0),
    }
}

fn unavailable_count(_: &culprit_model::i18n::Message) -> usize {
    0
}

fn run_explain(originals: &[RecordedRead<Sample>]) -> Vec<usize> {
    explain(
        originals,
        interpreted,
        unavailable_count,
        culprit_model::message!("view.table_memory.invalid"),
        |shown, total| {
            culprit_model::message!(
                "view.table_memory.presentation_limited",
                shown = shown.to_string(),
                total = total.to_string()
            )
        },
    )
    .unwrap()
}

#[test]
fn imported_exact_repeats_are_idempotent_and_explicit_unavailable_markers_remain_independent() {
    let entry = captured("1", 7);
    let marker = RecordedRead::Unavailable { reason: culprit_model::message!("view.table_memory.sharing_withheld") };
    let raw = vec![entry.clone(), marker.clone(), entry, marker];
    let raw: Vec<RecordedRead<Sample>> = serde_json::from_slice(&serde_json::to_vec(&raw).unwrap()).unwrap();
    assert_eq!(run_explain(&raw), vec![1, 0, 0]);
}

#[test]
fn conflicts_after_the_presentation_cap_withdraw_every_measured_copy_and_preserve_raw_overflow() {
    let first = captured("1", 7);
    let contradictory = captured("1", 8);
    let marker = RecordedRead::Unavailable { reason: culprit_model::message!("view.table_memory.sharing_withheld") };
    let mut raw = vec![first];
    raw.extend(std::iter::repeat_n(marker, MAX_RECORDED_OPERATIONAL_READS + 1));
    raw.push(contradictory);
    let before = serde_json::to_value(&raw).unwrap();
    let output = run_explain(&raw);
    assert_eq!(output.len(), MAX_RECORDED_OPERATIONAL_READS + 1);
    assert!(output.iter().all(|value| *value == 0));
    assert_eq!(serde_json::to_value(&raw).unwrap(), before);
    assert_eq!(run_explain(&raw), output);
}

#[test]
fn a_family_refusal_never_mutates_the_raw_original_or_creates_another_identity_free_marker() {
    fn refuse(_: &RecordedRead<Sample>) -> Result<usize> {
        Err(CollectionStop::InvalidPage.error())
    }
    let raw = vec![captured("1", 7)];
    let before = serde_json::to_value(&raw).unwrap();
    let output =
        explain(&raw, refuse, unavailable_count, culprit_model::message!("view.table_memory.invalid"), |_, _| {
            culprit_model::message!("view.table_memory.invalid")
        })
        .unwrap();
    assert_eq!(output, vec![0]);
    assert_eq!(serde_json::to_value(&raw).unwrap(), before);
}
