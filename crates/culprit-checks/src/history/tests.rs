use super::*;

/// The clock of a file may differ from the scan inside it by a second. Later files are never read.
#[test]
fn a_file_is_read_when_it_can_hold_a_scan_of_the_period() {
    const NOW: &str = "2026-10-31T12:00:00Z";
    let window = HistoryWindow::before(NOW).unwrap();
    let now = epoch(NOW).unwrap();
    let first = now - HISTORY_SECONDS;
    assert_eq!([first - 1.1, first - 1.0, first].map(|at| window.includes_file(at)), [false, true, true]);
    assert_eq!([now - 0.1, now, now + 1.0].map(|at| window.includes_file(at)), [true, false, false]);
    assert!(window.includes("2026-10-01T12:00:00Z"));
    assert!(!window.includes("2026-10-01T11:59:59Z"));
    assert!(!window.includes(NOW));
    assert!(HistoryWindow::before("yesterday").is_none());
}

#[test]
fn a_comparison_without_the_tables_or_the_indexes_leaves_a_gap_in_the_indexes() {
    use culprit_model::coverage::sources::{COLUMNS, INDEXES, TABLES};
    use culprit_model::events::{EventKind, EventSource};
    let gap = |kind, object| {
        let (source, at) = (EventSource::Scans, "2026-10-31T12:00:00Z");
        ages::Evidence { kind, source, action: None, table: None, object, at, start: 0.0 }.is_index_gap()
    };
    for (object, expected) in [(Some(INDEXES), true), (Some(TABLES), true), (Some(COLUMNS), false), (None, false)] {
        assert_eq!(gap(EventKind::NotCompared, object), expected, "{object:?}");
        assert!(!gap(EventKind::Index, object));
    }
}
