use super::*;

fn batch(bytes: usize, complete: bool) -> ReadBatch<String> {
    ReadBatch { rows: vec!["x".repeat(bytes)], complete }
}
fn decode(record: String) -> Result<SnapshotRecord<String>> {
    Ok(SnapshotRecord { record, source: "fixture".into(), complete_scope: true })
}
fn declaration() -> PagedSnapshotDescription<()> {
    PagedSnapshotDescription {
        dataset: (),
        sources: vec!["fixture".into()],
        observed_from: "2026-10-01T10:00:00Z".into(),
    }
}
fn finish(pages: &SnapshotPages<String>) -> Result<StateSnapshotDescription<()>> {
    pages.completion(&declaration(), "2026-10-01T10:01:00Z".into(), vec![SnapshotScope::complete("fixture")])
}

#[test]
fn separate_native_batches_share_one_snapshot_byte_limit() {
    // Each admitted string has two JSON quotes. A payload of 1024 fits a 2048-byte page with its envelope.
    let budget = CollectionBudget { page_bytes: 2048, total_bytes: 2048, ..Default::default() };
    let mut pages = SnapshotPages::new(&budget).unwrap();
    for _ in 0..2 {
        pages.admit(batch(1022, false), decode).unwrap();
        assert!(matches!(pages.next_page(), Ok(CollectionReadFields::Page { next_cursor: Some(_), .. })));
    }
    assert!(matches!(pages.admit(batch(1, true), decode), Err(error) if
        CollectionStop::from_error(&error) == CollectionStop::ByteLimit));
    assert!(finish(&pages).is_err());
    assert!(pages.next_page().is_err());
}

#[test]
fn no_batch_can_overwrite_undelivered_rows_or_extend_a_drained_snapshot() {
    let budget = CollectionBudget { page_rows: 1, max_snapshot_rows: 2, ..Default::default() };
    let mut pages = SnapshotPages::new(&budget).unwrap();
    let rows = vec!["a".to_owned(), "b".to_owned()];
    pages.admit(ReadBatch { rows, complete: true }, decode).unwrap();
    assert!(pages.admit(batch(1, true), decode).is_err());
    assert!(finish(&pages).is_err());
    assert!(matches!(pages.next_page(), Ok(CollectionReadFields::Page { next_cursor: Some(_), .. })));
    assert!(finish(&pages).is_err());
    assert!(matches!(pages.next_page(), Ok(CollectionReadFields::Page { next_cursor: None, .. })));
    assert!(pages.admit(batch(1, true), decode).is_err());
    assert_eq!(finish(&pages).unwrap().records, 2);
}

#[test]
fn a_source_without_some_of_its_rows_is_partial_and_says_which_column_cost_them() {
    let mut pages = SnapshotPages::new(&CollectionBudget::default()).unwrap();
    pages.admit(batch(1, true), decode).unwrap();
    pages.next_page().unwrap();
    for rows_left_out in [false, true] {
        let unread = culprit_model::coverage::UnreadCount { column: "executions".into(), rows: 1, rows_left_out };
        let scope = SnapshotScope::Available {
            source: "fixture".into(),
            complete: true,
            error_code: None,
            unread_counts: vec![unread.clone()],
            part: None,
        };
        let snapshot = pages.completion(&declaration(), "2026-10-01T10:01:00Z".into(), vec![scope]).unwrap();
        assert!(snapshot.is_valid());
        assert_eq!(snapshot.sources[0].fully_observed(), !rows_left_out);
        assert_eq!(snapshot.sources[0].unread_counts, [unread]);
    }
}

#[test]
fn malformed_or_over_budget_batches_are_rejected_before_decoding() {
    let budget = CollectionBudget { max_snapshot_rows: 1, ..Default::default() };
    let mut pages = SnapshotPages::<String>::new(&budget).unwrap();
    for rows in [vec![], vec![1, 2]] {
        assert!(pages.admit(ReadBatch { rows, complete: false }, |_| panic!("unexpected decode")).is_err());
    }
    pages.admit(batch(4, true), decode).unwrap();
    pages.next_page().unwrap();
    let mut duplicate = declaration();
    duplicate.sources.push("fixture".into());
    assert!(
        pages.completion(&duplicate, "2026-10-01T10:01:00Z".into(), vec![SnapshotScope::complete("fixture")]).is_err()
    );
    assert!(
        pages
            .completion(
                &declaration(),
                "2026-10-01T10:01:00Z".into(),
                vec![SnapshotScope::NotApplicable { source: "fixture".into() }]
            )
            .is_err()
    );
    assert_eq!(finish(&pages).unwrap().sources[0].records, 1);
}
