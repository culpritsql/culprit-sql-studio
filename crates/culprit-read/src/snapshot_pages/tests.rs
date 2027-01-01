use super::*;
use culprit_model::{
    SourceState, UnplacedAnswer,
    coverage::{HiddenRows, UnmatchedTables, UnopenedTables, UnreadAnswer},
    error_detail::CollectionStop,
};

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
    let budget = CollectionBudget { page_bytes: 2048, total_bytes: 4096, ..Default::default() };
    let mut pages = SnapshotPages::new(&budget, &declaration().sources).unwrap();
    for _ in 0..2 {
        pages.admit(batch(1022, false), decode).unwrap();
        assert!(matches!(pages.next_page(), Ok(CollectionReadFields::Page { next_cursor: Some(_), .. })));
    }
    pages.admit(batch(1, true), decode).unwrap();
    assert!(
        matches!(pages.next_page(), Ok(CollectionReadFields::Page { records, next_cursor: None }) if records.is_empty())
    );
    let snapshot = finish(&pages).unwrap();
    assert!(snapshot.is_valid());
    let source = &snapshot.sources[0];
    assert_eq!(
        (source.records, source.state, source.stopped),
        (2, SourceState::Partial, Some(CollectionStop::ByteLimit))
    );
}

/// A row that is too large for a page used to cost all the others.
#[test]
fn a_row_that_is_too_large_ends_its_source_and_costs_no_other_one() {
    let budget = CollectionBudget { page_bytes: 2048, total_bytes: 16_384, ..Default::default() };
    let sources = ["files".to_owned(), "tables".to_owned()];
    let read = |rows: &[(&str, usize)]| {
        let mut pages = SnapshotPages::new(&budget, &sources).unwrap();
        let rows = rows.iter().map(|&(source, bytes)| (source.to_owned(), bytes)).collect();
        pages.admit(ReadBatch { rows, complete: true }, |(source, bytes)| {
            Ok(SnapshotRecord { record: "x".repeat(bytes), source, complete_scope: true })
        })?;
        while let CollectionReadFields::Page { next_cursor: Some(_), .. } = pages.next_page()? {}
        let declared = PagedSnapshotDescription { sources: sources.to_vec(), ..declaration() };
        let scopes = sources.iter().cloned().map(SnapshotScope::complete).collect();
        let snapshot = pages.completion(&declared, "2026-10-01T10:01:00Z".into(), scopes)?;
        Ok::<_, culprit_model::Error>(snapshot.sources.iter().map(|one| (one.records, one.stopped)).collect::<Vec<_>>())
    };
    let too_large = Some(CollectionStop::ByteLimit);
    assert_eq!(
        read(&[("files", 1022), ("files", 1023), ("files", 1), ("tables", 1)]).unwrap(),
        [(1, too_large), (1, None)]
    );
    assert_eq!(read(&[("files", 9_000), ("tables", 1)]).unwrap(), [(0, too_large), (1, None)]);
    let nothing = read(&[("files", 1023), ("files", 1)]).unwrap_err();
    assert_eq!(
        CollectionStop::from_error(&nothing),
        CollectionStop::ByteLimit,
        "nothing was read, and not that nothing is there"
    );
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
            failure: None,
            unread_counts: vec![unread.clone()],
            part: None,
            unread_texts: None,
            unread_use: None,
            other_members: None,
            unproven_right: None,
            unplaced: None,
            hidden_start: None,
            server_started_at: None,
        };
        let snapshot = pages.completion(&declaration(), "2026-10-01T10:01:00Z".into(), vec![scope]).unwrap();
        assert!(snapshot.is_valid());
        assert_eq!(snapshot.sources[0].fully_observed(), !rows_left_out);
        assert_eq!(snapshot.sources[0].unread_counts, [unread]);
    }
}

#[test]
fn a_source_whose_statements_have_no_sql_is_complete_and_says_why() {
    let mut pages = SnapshotPages::new(&CollectionBudget::default(), &declaration().sources).unwrap();
    pages.admit(batch(1, true), decode).unwrap();
    pages.next_page().unwrap();
    let unread_texts = Some(UnreadAnswer::Stopped(CollectionStop::StorageFailed));
    let scope = SnapshotScope::Available {
        source: "fixture".into(),
        failure: None,
        unread_counts: vec![],
        part: None,
        unread_texts: unread_texts.clone(),
        unread_use: None,
        other_members: None,
        unproven_right: None,
        unplaced: None,
        hidden_start: None,
        server_started_at: None,
    };
    let snapshot = pages.completion(&declaration(), "2026-10-01T10:01:00Z".into(), vec![scope]).unwrap();
    assert!(snapshot.is_valid() && snapshot.sources[0].fully_observed());
    assert_eq!(snapshot.sources[0].unread_texts, unread_texts);
}

#[test]
fn a_source_that_says_when_its_server_was_started_is_complete() {
    let mut pages = SnapshotPages::new(&CollectionBudget::default(), &declaration().sources).unwrap();
    pages.admit(batch(1, true), decode).unwrap();
    pages.next_page().unwrap();
    let mut scope = SnapshotScope::complete("fixture");
    let started = culprit_model::UtcInstant::parse("2026-10-01T03:00:00Z").unwrap();
    let SnapshotScope::Available { server_started_at, .. } = &mut scope else { panic!() };
    *server_started_at = Some(Box::new(started.clone()));
    let snapshot = pages.completion(&declaration(), "2026-10-01T10:01:00Z".into(), vec![scope]).unwrap();
    assert!(snapshot.is_valid() && snapshot.sources[0].fully_observed());
    assert_eq!(snapshot.server_started_at(), Some(&started));
}

#[test]
fn a_source_that_may_lack_rows_names_the_right_that_nobody_could_ask_about() {
    let mut pages = SnapshotPages::new(&CollectionBudget::default(), &declaration().sources).unwrap();
    pages.admit(batch(1, true), decode).unwrap();
    pages.next_page().unwrap();
    let scope = SnapshotScope::complete("fixture").without_hidden(Some(HiddenRows::NotKnown("SEE ALL")));
    let snapshot = pages.completion(&declaration(), "2026-10-01T10:01:00Z".into(), vec![scope]).unwrap();
    let [source] = snapshot.sources.as_slice() else { panic!("one source") };
    assert!(snapshot.is_valid() && !source.fully_observed());
    assert_eq!((source.state, source.unproven_right.as_deref()), (SourceState::Partial, Some("SEE ALL")));
}

#[test]
fn a_source_whose_server_nobody_knows_keeps_its_rows_and_names_the_right_that_shows_it() {
    let mut pages = SnapshotPages::new(&CollectionBudget::default(), &declaration().sources).unwrap();
    pages.admit(batch(1, true), decode).unwrap();
    pages.next_page().unwrap();
    let missing = UnplacedAnswer::new("start", None).needs("SEE STATE");
    let mut scope = SnapshotScope::complete("fixture");
    let SnapshotScope::Available { unplaced, .. } = &mut scope else { panic!() };
    *unplaced = Some(Box::new(missing.clone()));
    let snapshot = pages.completion(&declaration(), "2026-10-01T10:01:00Z".into(), vec![scope]).unwrap();
    let [source] = snapshot.sources.as_slice() else { panic!("one source") };
    assert!(snapshot.is_valid() && !source.fully_observed());
    assert_eq!((source.state, source.records, source.unplaced.as_ref()), (SourceState::Partial, 1, Some(&missing)));
}

#[test]
fn a_page_waits_for_the_batches_that_fill_it() {
    let budget = CollectionBudget { page_rows: 4, ..Default::default() };
    let mut pages = SnapshotPages::new(&budget, &declaration().sources).unwrap();
    let batch = |rows, complete| ReadBatch { rows: vec!["row".to_owned(); rows], complete };
    let sent = |pages: &mut SnapshotPages<String>| {
        let CollectionReadFields::Page { records, next_cursor } = pages.next_page().unwrap() else { panic!("a page") };
        (records.len(), next_cursor.is_some())
    };
    pages.admit(batch(3, false), decode).unwrap();
    assert!(pages.needs_batch() && pages.next_page().is_err());
    pages.admit(batch(3, false), decode).unwrap();
    assert_eq!((pages.needs_batch(), sent(&mut pages)), (false, (4, true)));
    pages.admit(batch(1, true), decode).unwrap();
    assert_eq!((pages.needs_batch(), sent(&mut pages)), (false, (3, false)));
    assert_eq!(finish(&pages).unwrap().records, 7);
}

#[test]
fn a_list_that_fills_every_page_of_its_capture_needs_no_other_one_to_end() {
    let budget = CollectionBudget { page_rows: 2, max_pages: 2, max_snapshot_rows: 4, ..Default::default() };
    let mut pages = SnapshotPages::new(&budget, &declaration().sources).unwrap();
    let batch = |rows, complete| ReadBatch { rows: vec!["row".to_owned(); rows], complete };
    let mut page = |batches: &[(usize, bool)]| {
        for &(rows, complete) in batches {
            assert!(pages.needs_batch());
            pages.admit(batch(rows, complete), decode).unwrap();
        }
        let CollectionReadFields::Page { records, next_cursor } = pages.next_page().unwrap() else { panic!("a page") };
        (records.len(), next_cursor.is_some())
    };
    assert_eq!(page(&[(2, false)]), (2, true));
    assert_eq!(page(&[(2, false), (0, true)]), (2, false));
}

/// The rows of a table that is gone are too many, and a capture without place for all rows has too few.
#[test]
fn a_list_that_was_cut_doesnt_claim_to_be_whole_apart_from_its_gone_tables() {
    let gone = || SourcePart::Tables(ListedTables::Without { gone: vec!["orders".into()] });
    let read = |max_snapshot_rows, part| {
        let budget = CollectionBudget { max_snapshot_rows, ..Default::default() };
        let mut pages = SnapshotPages::new(&budget, &declaration().sources).unwrap();
        pages.admit(ReadBatch { rows: vec!["orders".to_owned(), "users".into()], complete: true }, decode).unwrap();
        pages.next_page().unwrap();
        let scope = SnapshotScope::Available {
            source: "fixture".into(),
            failure: None,
            unread_counts: vec![],
            part: Some(part),
            unread_texts: None,
            unread_use: None,
            other_members: None,
            unproven_right: None,
            unplaced: None,
            hidden_start: None,
            server_started_at: None,
        };
        let snapshot = pages.completion(&declaration(), "2026-10-01T10:01:00Z".into(), vec![scope]).unwrap();
        assert!(snapshot.is_valid());
        let source = &snapshot.sources[0];
        (source.state, source.stopped, source.unopened_tables.clone())
    };
    assert_eq!(read(2, gone()), (SourceState::Collected, None, None));
    assert_eq!(read(1, gone()), (SourceState::Partial, Some(CollectionStop::RowLimit), None));
    let tables = UnopenedTables::new(1, ["lines".to_owned()]);
    let unopened = || SourcePart::WithoutUnopened { tables: tables.clone(), rest: Some(Box::new(gone())) };
    assert_eq!(read(2, unopened()), (SourceState::Partial, None, Some(tables.clone())));
    let both = (SourceState::Partial, Some(CollectionStop::RowLimit), Some(tables.clone()));
    assert_eq!(read(1, unopened()), both);
    let unmatched = || {
        let tables = Box::new(UnmatchedTables::of(["lines".to_owned()], None).unwrap());
        SourcePart::WithoutUnmatched { tables, rest: Some(Box::new(gone())) }
    };
    assert_eq!(read(2, unmatched()), (SourceState::Partial, None, None));
    assert_eq!(read(1, unmatched()), (SourceState::Partial, Some(CollectionStop::RowLimit), None));
}

type Read = Vec<(u32, SourceState, Option<CollectionStop>)>;

fn capture(limit: u32, rows: &[(&str, usize)]) -> Read {
    read(CollectionBudget { page_rows: 2, max_snapshot_rows: limit, ..Default::default() }, 0, rows)
}

/// Each row takes 2 KB in the file, and the file has room for as many of them.
fn capture_of_bytes(limit: u32, rows: &[(&str, usize)]) -> Read {
    let total_bytes = limit * 2048;
    let budget = CollectionBudget { page_bytes: total_bytes.min(4096), total_bytes, ..Default::default() };
    read(budget, 1022, rows)
}

/// The sources of a capture, each with these rows, as a reader sends them: one batch after the other.
fn read(budget: CollectionBudget, payload: usize, rows: &[(&str, usize)]) -> Read {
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
                    Ok(SnapshotRecord {
                        record: format!("{source:x<payload$}"),
                        source: source.into(),
                        complete_scope: true,
                    })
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
    assert!(snapshot.is_valid() && snapshot.records == sent && sent <= budget.max_snapshot_rows);
    assert!(sent as usize * (payload + 2 + 1024) <= budget.total_bytes as usize);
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

/// One statement can read several sources and end at its limit. The source whose row didn't fit has more for certain.
#[test]
fn of_the_sources_of_a_cut_statement_only_the_one_that_lost_a_row_surely_has_more() {
    let budget = CollectionBudget { max_snapshot_rows: 2, ..Default::default() };
    let sources = ["waits".to_owned(), "files".to_owned()];
    let declared = PagedSnapshotDescription { sources: sources.to_vec(), ..declaration() };
    let mut pages = SnapshotPages::new(&budget, &sources).unwrap();
    let record =
        |source: &str| SnapshotRecord { source: source.into(), record: source.to_owned(), complete_scope: true };
    let rows = ["waits", "files", "files"].map(record).to_vec();
    pages.admit(ReadBatch { rows, complete: true }, Ok).unwrap();
    while pages.next_page().is_ok() {}
    let scopes = sources.map(|source| SnapshotScope::Available {
        source,
        failure: None,
        unread_counts: Vec::new(),
        part: Some(SourcePart::UnknownRest),
        unread_texts: None,
        unread_use: None,
        other_members: None,
        unproven_right: None,
        unplaced: None,
        hidden_start: None,
        server_started_at: None,
    });
    let snapshot = pages.completion(&declared, "2026-10-01T10:01:00Z".into(), scopes.into()).unwrap();
    let told = snapshot.sources.iter().map(|source| (source.records, source.stopped, source.unknown_rest));
    assert_eq!(told.collect::<Vec<_>>(), [(1, None, true), (1, Some(CollectionStop::RowLimit), false)]);
}

/// The same with a limit of bytes. A third of a row more is kept free for each source, so the parts differ by one row.
#[test]
fn a_long_list_is_cut_at_a_limit_of_bytes_like_at_one_of_rows() {
    let whole = |rows| (rows, SourceState::Collected, None);
    let cut = |rows| (rows, SourceState::Partial, Some(CollectionStop::ByteLimit));
    assert_eq!(capture_of_bytes(10, &[("tables", 10)]), [whole(10)]);
    assert_eq!(capture_of_bytes(10, &[("tables", 11)]), [cut(10)]);
    assert_eq!(capture_of_bytes(1, &[("tables", 2)]), [cut(1)]);
    assert_eq!(capture_of_bytes(20, &[("waits", 3), ("files", 90), ("tables", 5)]), [whole(3), cut(13), cut(4)]);
    assert_eq!(capture_of_bytes(20, &[("waits", 3), ("files", 90), ("tables", 3)]), [whole(3), cut(14), whole(3)]);
}

/// The place that is kept for later sources isn't lost when they don't need it.
#[test]
fn a_capture_whose_rows_all_fit_is_whole_however_they_are_spread() {
    for rows in [[3, 4, 13], [13, 4, 3], [20, 0, 0], [19, 0, 1], [15, 5, 0], [0, 20, 0], [1, 18, 1]] {
        let sources = [("waits", rows[0]), ("files", rows[1]), ("tables", rows[2])];
        let whole = rows.map(|rows| match rows {
            0 => (0, SourceState::Empty, None),
            _ => (rows as u32, SourceState::Collected, None),
        });
        assert_eq!(capture(20, &sources), whole, "{rows:?}");
        assert_eq!(capture_of_bytes(20, &sources), whole, "{rows:?}");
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
