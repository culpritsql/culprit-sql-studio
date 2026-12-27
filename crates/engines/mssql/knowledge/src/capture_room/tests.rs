use super::*;

fn budget() -> CollectionBudget {
    CollectionBudget { page_rows: 2, page_bytes: 10_000, total_bytes: 20_000, max_pages: 4, ..Default::default() }
}

#[test]
fn a_capture_without_room_keeps_its_rows_unless_it_has_none() {
    let mut room = CaptureRoom::new(5, &budget());
    assert!(room.has_row() && room.keep(9_000).unwrap());
    assert!(!room.is_cut_short());
    assert!(!room.keep(9_000).unwrap(), "two rows of this size with what the file adds are over 20,000 bytes");
    assert!(room.is_cut_short() && !room.has_row(), "a smaller row that comes later doesn't jump the queue");
    let refused = CaptureRoom::new(5, &budget()).keep(20_000).unwrap_err();
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::ByteLimit);
}

#[test]
fn another_statement_needs_its_whole_limit_and_time_for_the_last_look() {
    let room = CaptureRoom::new(5, &CollectionBudget { statement_timeout_ms: 5_000, ..budget() });
    assert!(room.has_time(Duration::from_secs(6)));
    assert!(!room.has_time(Duration::from_millis(5_999)));
}

#[test]
fn each_batch_begins_a_page_and_one_page_is_kept_for_the_end() {
    let mut pages = PageRoom::new(&budget());
    pages.begin_batch();
    // Two rows fill the first page, and the third needs another one.
    assert!((0..3).all(|_| pages.has_room(100)));
    pages.begin_batch();
    assert!(pages.has_room(100));
    pages.begin_batch();
    assert!(!pages.has_room(100), "the fourth page is for the end");
    let mut pages = PageRoom::new(&budget());
    assert!(pages.has_room(5_000) && pages.has_room(5_000));
    assert_eq!(pages.pages_left, 1, "two rows of this size don't fit into one page");
    assert!(!PageRoom::new(&budget()).has_room(10_000), "no page has room for such a row");
}
