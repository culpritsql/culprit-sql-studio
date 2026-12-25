use super::*;

fn budget() -> CollectionBudget {
    CollectionBudget { total_bytes: 20_000, ..Default::default() }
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
