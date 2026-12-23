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
