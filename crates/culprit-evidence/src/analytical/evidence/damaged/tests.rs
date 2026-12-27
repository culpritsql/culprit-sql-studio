use super::DamagedRowSet;
use culprit_protocol::{DamagedRows, EvidenceGap, EvidenceGapReason};
use serde_json::json;

const FIRST: &str = "2026-12-26T03:12:00Z";
const LAST: &str = "2026-12-26T04:00:00Z";

fn gap(row_ordinal: Option<u32>, reason: EvidenceGapReason) -> EvidenceGap {
    EvidenceGap { stream: None, batch_id: row_ordinal.map(|_| "batch".into()), row_ordinal, reason }
}

#[test]
fn a_row_that_several_reads_met_is_one_row_and_the_set_says_from_when_they_are() {
    let mut met = DamagedRowSet::default();
    assert_eq!(met.told(), None);
    let listed = json!({"RangeId": "range", "BatchId": "batch", "RowOrdinal": 3, "RecordedAt": LAST});
    met.insert_listed(&[json!("range")], listed.as_object(), "RecordedAt");
    met.insert_row("range", "batch", 3, None);
    let missing = gap(Some(4), EvidenceGapReason::MissingRows);
    met.insert_gaps("range", FIRST, &[gap(Some(3), EvidenceGapReason::Damaged), missing]);
    let one = DamagedRows { rows: 1, from: Some(LAST.into()), until: Some(LAST.into()) };
    assert_eq!(met.told(), Some(one), "its own time comes before that of its capture");

    let mut others = DamagedRowSet::default();
    others.insert_gaps("range", FIRST, &[gap(None, EvidenceGapReason::Damaged)]);
    others.insert_listed(&[json!("nothing in it says where it belongs")], None, "RecordedAt");
    met.append(&mut others);
    assert_eq!(others.told(), None);
    assert_eq!(met.told(), Some(DamagedRows { rows: 3, from: Some(FIRST.into()), until: Some(LAST.into()) }));
}

#[test]
fn a_time_that_is_damaged_too_is_not_repeated() {
    let mut met = DamagedRowSet::default();
    met.insert_capture("range", Some("soon"));
    let told = met.told().unwrap();
    assert_eq!(told, DamagedRows { rows: 1, from: None, until: None });
    assert_eq!(told.explanation(), "1 row of the archive is damaged and isn't shown here.");
    met.insert_capture("another range", Some(FIRST));
    met.insert_capture("a third range", Some(LAST));
    let told = met.told().unwrap().explanation();
    assert!(told.starts_with("3 rows of the archive are damaged and aren't shown here. They were recorded between "));
}

#[test]
fn only_an_integrity_failure_can_be_treated_as_an_unusable_row() {
    use culprit_model::error_detail::DeliveryProblem;
    assert_eq!(super::intact(Ok(7)).unwrap(), Some(7));
    assert_eq!(super::intact::<u8>(Err(DeliveryProblem::Integrity.error())).unwrap(), None);
    let unavailable = DeliveryProblem::NotReady.error();
    assert_eq!(super::intact::<u8>(Err(unavailable.clone())).unwrap_err().detail, unavailable.detail);
}
