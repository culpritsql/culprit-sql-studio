use super::*;
use culprit_check_kit::test_support::{ScanFixture, findings};
use culprit_model::{Counter, finding::Finding, resources::SignalUnit, workload::QueryStat};

fn tables(created: u64, disk: Option<u64>, passes: Option<u64>) -> StatementTemporaryWork {
    StatementTemporaryWork::TableCreation {
        source: "fixture-statements".into(),
        created_tables: Some(Counter::new(created)),
        disk_tables: disk.map(Counter::new),
        sort_merge_passes: passes.map(Counter::new),
    }
}

fn reported(edit: impl FnOnce(&mut QueryStat)) -> Vec<Finding> {
    let scan = ScanFixture::healthy().query("report", "SELECT id FROM app.orders ORDER BY placed_at", edit);
    findings(&scan.admit(), &TemporaryWorkDiagnosis)
}

/// A temporary table in memory is no work on disk.
#[test]
fn only_work_that_reached_disk_is_reported() {
    let told = |work| !reported(|query| query.temporary_work = Some(work)).is_empty();
    assert!(!told(tables(9, Some(0), Some(0))));
    assert!(!told(tables(9, None, None)));
    assert!(told(tables(9, Some(1), Some(0))));
    assert!(told(tables(9, None, Some(1))));
}

/// What the whole database wrote stands beside the statement, where the server counts it and there is something.
#[test]
fn the_temporary_files_of_the_whole_database_stand_beside_the_statement() {
    let caveats = |bytes: Option<f64>| {
        let mut scan =
            ScanFixture::healthy().query("report", "SELECT id FROM app.orders ORDER BY placed_at", |query| {
                query.temporary_work = Some(tables(9, Some(1), None));
            });
        if let Some(bytes) = bytes {
            scan = scan.signal(signal_id::TEMP_BYTES, bytes, SignalUnit::Bytes);
        }
        findings(&scan.admit(), &TemporaryWorkDiagnosis).remove(0).caveats
    };
    assert_eq!(caveats(Some(0.0)), caveats(None));
    let with = caveats(Some(3.0 * 1024.0 * 1024.0 * 1024.0));
    assert_eq!(with.len(), caveats(None).len() + 1);
    assert!(with.last().unwrap().ends_with(", by the whole database: 3.0 GB."), "{with:?}");
}

/// A statement that no longer runs is history.
#[test]
fn a_statement_that_stopped_is_history() {
    let told = |last_seen: &str| {
        let finding = reported(|query| {
            query.temporary_work = Some(tables(9, Some(1), None));
            query.first_seen = Some(ScanFixture::WINDOW_START.into());
            query.last_seen = Some(last_seen.into());
        });
        finding[0].actionability
    };
    assert_eq!(told(ScanFixture::TAKEN_AT), Actionability::Information);
    assert_eq!(told("2026-10-08T12:00:00Z"), Actionability::History);
}
