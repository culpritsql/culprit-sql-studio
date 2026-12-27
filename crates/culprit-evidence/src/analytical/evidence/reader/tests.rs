use super::*;
use crate::analytical::{
    evidence::test_support::{captured, committed},
    test_support::{FixtureDomain, delivered::DeliveredRows},
};
use serde_json::json;

async fn listed(items: &[Value]) -> Result<Listed<u64>> {
    let capture = captured(1, 1);
    let contract = &capture.manifest.contract;
    let reader = DeliveredRows::new(contract).into_reader();
    let rows = items.iter().cloned().map(|value| vec![value]).collect::<Vec<_>>();
    let page = AnalyticalReadPage { response_bytes: serde_json::to_vec(&rows).unwrap().len(), rows };
    reader
        .read_candidates(
            contract,
            2,
            EvidenceReadBudget::default(),
            "RecordedAt",
            |_| async move { Ok(page) },
            |_, row| Ok(Map::from_iter([("Value".to_owned(), row[0].clone())])),
            |_, fields| fields["Value"].as_u64().ok_or_else(invalid),
        )
        .await
}

#[tokio::test]
async fn a_list_charges_its_single_lookahead_but_never_returns_or_decodes_it() {
    let full = listed(&[json!(1), json!(2)]).await.unwrap();
    assert_eq!(full.rows, [1, 2]);
    assert!(!full.has_more);
    assert_eq!(full.charged_rows, 2);

    let more = listed(&[json!(1), json!(2), Value::Null]).await.unwrap();
    assert_eq!(more.rows, [1, 2]);
    assert!(more.has_more);
    assert_eq!(more.charged_rows, 3);
    assert!(more.damaged.told().is_none());

    let oversized = listed(&[json!(1), json!(2), json!(3), json!(4)]).await;
    assert_eq!(oversized.err().unwrap().detail, DeliveryProblem::Integrity.error().detail);
}

#[tokio::test]
async fn only_a_page_that_can_resume_defers_damage_after_its_last_readable_row() {
    let final_page = listed(&[json!(1), Value::Null]).await.unwrap();
    assert_eq!(final_page.rows, [1]);
    assert_eq!(final_page.damaged.told().unwrap().rows, 1);

    let continuing = listed(&[json!(1), Value::Null, json!(3)]).await.unwrap();
    assert!(continuing.has_more);
    assert!(continuing.damaged.told().is_none());

    let unreadable = listed(&[Value::Null, json!("bad"), json!(3)]).await.unwrap();
    assert!(unreadable.has_more);
    assert!(unreadable.rows.is_empty());
    assert_eq!(unreadable.damaged.told().unwrap().rows, 2);
}

async fn after_change(position: usize, column: &str, value: Value) -> EvidenceCapture<FixtureDomain> {
    let store = captured(1, 2);
    let range = committed(&store).await;
    let mut archive = DeliveredRows::new(&store.manifest.contract);
    archive.add(&range, &store).await;
    archive.replace_value(&store.manifest.batches[0], position, column, value);
    let budget = EvidenceReadBudget { page_rows: 1, ..Default::default() };
    archive.into_reader().read_capture(&range, &[EvidenceFamily::ResourceSamples], budget, None).await.unwrap()
}

/// Timestamps in the archive have nine fractional digits. The receipt of the undamaged fixture uses its
/// source precision, so a valid projection still needs its original. Damage must stay local to the other row.
fn assert_isolated(capture: &EvidenceCapture<FixtureDomain>, damaged: u32) {
    assert_eq!(capture.gaps().len(), 2, "{:?}", capture.gaps());
    for ordinal in [1, 2] {
        let row = capture.gaps().iter().find(|gap| gap.row_ordinal == Some(ordinal)).unwrap();
        let expected = if ordinal == damaged {
            EvidenceGapReason::Damaged
        } else {
            EvidenceGapReason::NativeRepresentationRequired
        };
        assert_eq!(row.reason, expected);
    }
}

#[tokio::test]
async fn an_ordinal_from_a_neighboring_page_cannot_supply_a_misplaced_row() {
    let next = after_change(0, "RowOrdinal", json!(2)).await;
    assert_isolated(&next, 1);
    let previous = after_change(1, "RowOrdinal", json!(1)).await;
    assert_isolated(&previous, 2);
}

#[tokio::test]
async fn an_altered_sample_on_the_right_page_does_not_invalidate_the_other_sample() {
    let capture = after_change(0, "SampleAt", json!("2024-01-01T10:00:01.000567Z")).await;
    assert_isolated(&capture, 1);
}
