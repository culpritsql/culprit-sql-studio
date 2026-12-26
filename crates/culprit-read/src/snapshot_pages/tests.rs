use super::*;
use culprit_model::{SourceState, error_detail::CollectionStop};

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
    let mut pages = SnapshotPages::new(&budget, &declaration().sources).unwrap();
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
    let mut pages = SnapshotPages::new(&budget, &declaration().sources).unwrap();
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
    let mut pages = SnapshotPages::new(&CollectionBudget::default(), &declaration().sources).unwrap();
    pages.admit(batch(1, true), decode).unwrap();
    pages.next_page().unwrap();
    for rows_left_out in [false, true] {
        let unread = culprit_model::coverage::UnreadCount { column: "executions".into(), rows: 1, rows_left_out };
        let scope = SnapshotScope::Available {
            source: "fixture".into(),
            complete: true,
            failure: None,
            unread_counts: vec![unread.clone()],
            part: None,
        };
        let snapshot = pages.completion(&declaration(), "2026-10-01T10:01:00Z".into(), vec![scope]).unwrap();
        assert!(snapshot.is_valid());
        assert_eq!(snapshot.sources[0].fully_observed(), !rows_left_out);
        assert_eq!(snapshot.sources[0].unread_counts, [unread]);
    }
}

/// The sources of a capture, each with these rows, as a reader sends them: one batch after the other.
fn capture(limit: u32, rows: &[(&str, usize)]) -> Vec<(u32, SourceState, Option<CollectionStop>)> {
    let budget = CollectionBudget { page_rows: 2, max_snapshot_rows: limit, ..Default::default() };
    let sources = rows.iter().map(|(source, _)| (*source).to_owned()).collect::<Vec<_>>();
    let declared = PagedSnapshotDescription { sources: sources.clone(), ..declaration() };
    let mut pages = SnapshotPages::new(&budget, &sources).unwrap();
    let mut batches = rows
        .iter()
        .flat_map(|&(source, rows)| {
            std::iter::repeat_n(source, rows).collect::<Vec<_>>().chunks(3).map(<[_]>::to_vec).collect::<Vec<_>>()
        })
        .collect::<Vec<_>>()
        .into_iter()
        .peekable();
    let mut sent = 0;
    loop {
        while pages.needs_batch() {
            let rows = batches.next().unwrap_or_default();
            let complete = batches.peek().is_none();
            pages
                .admit(ReadBatch { rows, complete }, |source| {
                    Ok(SnapshotRecord { record: source.to_owned(), source: source.into(), complete_scope: true })
                })
                .unwrap();
        }
        let CollectionReadFields::Page { records, next_cursor } = pages.next_page().unwrap() else { panic!("a page") };
        sent += records.len() as u32;
        if next_cursor.is_none() {
            break;
        }
    }
    let scopes = sources.into_iter().map(SnapshotScope::complete).collect();
    let snapshot = pages.completion(&declared, "2026-10-01T10:01:00Z".into(), scopes).unwrap();
    assert!(snapshot.is_valid() && snapshot.records == sent && sent <= limit);
    snapshot.sources.iter().map(|source| (source.records, source.state, source.stopped)).collect()
}

/// One row more than the limit used to cost the whole capture.
#[test]
fn a_list_that_is_too_long_keeps_its_first_rows_and_says_that_there_are_more() {
    let whole = |rows| (rows, SourceState::Collected, None);
    let cut = |rows| (rows, SourceState::Partial, Some(CollectionStop::RowLimit));
    assert_eq!(capture(10, &[("tables", 10)]), [whole(10)]);
    assert_eq!(capture(10, &[("tables", 11)]), [cut(10)]);
    assert_eq!(capture(10, &[("tables", 40)]), [cut(10)]);
    assert_eq!(capture(1, &[("tables", 2)]), [cut(1)]);
}

/// Only the list that is too long is partial, wherever it stands.
#[test]
fn a_long_list_costs_no_other_source_its_rows() {
    let whole = |rows| (rows, SourceState::Collected, None);
    let cut = |rows| (rows, SourceState::Partial, Some(CollectionStop::RowLimit));
    assert_eq!(capture(20, &[("waits", 3), ("files", 90), ("tables", 5)]), [whole(3), cut(14), cut(3)]);
    assert_eq!(capture(20, &[("waits", 3), ("files", 90), ("tables", 3)]), [whole(3), cut(14), whole(3)]);
    assert_eq!(capture(20, &[("files", 90), ("waits", 2), ("tables", 2)]), [cut(16), whole(2), whole(2)]);
}

/// The place that is kept for later sources isn't lost when they don't need it.
#[test]
fn a_capture_whose_rows_all_fit_is_whole_however_they_are_spread() {
    for rows in [[3, 4, 13], [13, 4, 3], [20, 0, 0], [19, 0, 1], [15, 5, 0], [0, 20, 0], [1, 18, 1]] {
        let read = capture(20, &[("waits", rows[0]), ("files", rows[1]), ("tables", rows[2])]);
        let whole = rows.map(|rows| match rows {
            0 => (0, SourceState::Empty, None),
            _ => (rows as u32, SourceState::Collected, None),
        });
        assert_eq!(read, whole, "{rows:?}");
    }
}

#[test]
fn a_batch_without_rows_that_isnt_the_last_one_is_malformed() {
    let budget = CollectionBudget { max_snapshot_rows: 1, ..Default::default() };
    let mut pages = SnapshotPages::<String>::new(&budget, &declaration().sources).unwrap();
    let empty = ReadBatch::<String> { rows: vec![], complete: false };
    assert!(pages.admit(empty, |_| panic!("unexpected decode")).is_err());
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
