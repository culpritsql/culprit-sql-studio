use super::*;
use crate::fixture_admission::fixture_roster;
use std::fs;

const SCAN: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/postgres-demo.json"));
const NOW: &str = "2026-10-19T12:00:00Z";

#[test]
fn absent_history_and_optional_sidecars_are_quiet_but_an_unreadable_listing_is_reported_once() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("not-created");
    for path in [dir.path(), missing.as_path()] {
        let history = SavedHistory::new(path, fixture_roster());
        assert!(history.counters_history(NOW).is_empty());
        assert_eq!(history.counts(), HistoryReadCounts::default());
        assert!(history.counts().diagnostic().is_none());
    }

    let report = dir.path().join("20261019T090000.000Z.json");
    fs::write(&report, SCAN).unwrap();
    let history = SavedHistory::new(dir.path(), fixture_roster());
    assert!(history.counters_history(NOW).is_empty());
    assert!(history.overview_scans().is_empty());
    assert_eq!(history.counts().missing_sidecars, 2);
    assert!(history.counts().diagnostic().is_none());

    let invalid_directory = SavedHistory::new(&report, fixture_roster());
    assert!(invalid_directory.scans().is_empty());
    assert!(invalid_directory.overview_scans().is_empty());
    assert_eq!(invalid_directory.counts().unreadable, 1);
    assert!(invalid_directory.counts().diagnostic().is_some());
}

#[test]
fn a_bad_counter_sidecar_preserves_both_valid_neighbors_and_does_not_expose_paths_or_contents() {
    let dir = tempfile::tempdir().unwrap();
    for hour in [8, 9, 10] {
        let path = dir.path().join(format!("20261019T{hour:02}0000.000Z.json"));
        fs::write(&path, SCAN).unwrap();
        let data = if hour == 9 {
            "PRIVATE_CORRUPT_SAMPLE".into()
        } else {
            serde_json::json!({
                "reference": null, "measurement": null,
                "taken_at": format!("2026-10-19T{hour:02}:00:00Z"),
                "database": "PRIVATE_NAME", "total_time_ms": 10, "total_executions": hour,
                "queries": {}, "meta": {}
            })
            .to_string()
        };
        fs::write(path.with_extension("counters.json"), data).unwrap();
    }
    let history = SavedHistory::new(dir.path(), fixture_roster());
    let counters = history.counters(HistoryWindow::before(NOW).unwrap());
    assert_eq!(counters.iter().map(|value| value.total_executions).collect::<Vec<_>>(), [8.0, 10.0]);
    assert_eq!(history.counts(), HistoryReadCounts { usable: 2, unreadable: 1, ..Default::default() });
    let note = history.counts().diagnostic().unwrap().render();
    assert!(!note.contains("PRIVATE") && !note.contains(dir.path().to_str().unwrap()));
    assert_eq!(crate::reports::counters_history(dir.path(), NOW, fixture_roster()), counters);
}

#[test]
fn counter_windows_and_full_history_preserve_observed_clock_order_and_spelling() {
    let dir = tempfile::tempdir().unwrap();
    let times = ["2026-10-19T10:00:00+02:00", "2026-10-19T08:00:00.000000001Z", "2026-10-19T08:00:00.5Z"];
    for (hour, time) in [10, 9, 8].into_iter().zip(times) {
        let path = dir.path().join(format!("20261019T{hour:02}0000.000Z.json"));
        fs::write(&path, SCAN).unwrap();
        let counters = serde_json::json!({
            "reference": null, "measurement": null,
            "taken_at": time, "database": "shop", "total_time_ms": 10, "total_executions": hour,
            "queries": {}, "meta": {}
        });
        fs::write(path.with_extension("counters.json"), counters.to_string()).unwrap();
    }
    let history = SavedHistory::new(dir.path(), fixture_roster());
    for rows in [history.counters_history(NOW), history.counters(HistoryWindow::before(NOW).unwrap())] {
        assert_eq!(rows.iter().map(|row| row.taken_at.as_str()).collect::<Vec<_>>(), times);
    }

    let boundary = culprit_model::parse_utc_instant(times[2]).unwrap();
    let end = (boundary + chrono::TimeDelta::seconds(HISTORY_SECONDS as i64)).to_rfc3339();
    for rows in [history.counters_history(&end), history.counters(HistoryWindow::before(&end).unwrap())] {
        assert_eq!(rows.iter().map(|row| row.taken_at.as_str()).collect::<Vec<_>>(), [times[2]]);
    }
}

#[test]
fn incompatible_engines_and_versions_are_distinct_from_corrupt_saved_reports() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("known.json"), SCAN).unwrap();
    fs::write(dir.path().join("broken.json"), "{").unwrap();
    fs::write(dir.path().join("other-format.json"), r#"{"snapshot":{"format":0}}"#).unwrap();
    let excluded = culprit_portable_roster::builtin_subset(&[]).unwrap();
    let history = SavedHistory::new(dir.path(), &excluded);
    assert!(history.snapshot("known").is_none());
    assert!(history.operational("known").is_none());
    assert!(history.snapshot("other-format").is_none());
    assert!(history.snapshot("broken").is_none());
    assert_eq!(history.counts(), HistoryReadCounts { incompatible: 3, unreadable: 1, ..Default::default() });
    let included = SavedHistory::new(dir.path(), fixture_roster());
    assert!(included.snapshot("known").is_some());
    assert!(included.operational("known").is_some());
    assert_eq!(included.counts().usable, 2);
}

#[test]
fn failed_event_history_withholds_index_ages_and_keeps_scan_preparation_available() {
    let dir = tempfile::tempdir().unwrap();
    let mut snapshot: Snapshot = serde_json::from_str(SCAN).unwrap();
    snapshot.taken_at = NOW.into();
    let roster = fixture_roster();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    fs::write(dir.path().join("20261019T080000.000Z.json"), "{").unwrap();
    let history = SavedHistory::new(dir.path(), roster);
    assert!(history.events(&snapshot, 0.0, epoch(NOW).unwrap()).is_err());
    let prepared =
        history.prepare(Preparation::Scan { previous: None, recorded: Vec::new() }, &mut snapshot, owner).unwrap();
    assert!(prepared.age_inputs.is_empty());
    assert!(history.counts().unreadable > 0);
    assert_eq!(snapshot.notes.iter().filter(|note| note.collector == HISTORY_NOTE).count(), 1);
}
