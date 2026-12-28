use super::*;
use crate::capture_fixtures::storage::{StorageCase, file_summary::assert_storage_file_summary, storage_evidence};
use culprit_core::telemetry::*;
use culprit_model::t;
use culprit_mssql::resources::space::report::StorageReport;
use culprit_protocol::CollectionTarget;

fn report(case: StorageCase) -> StorageReport {
    let (source, rows) = storage_evidence(case);
    own_reports::storage::explained(&source, &rows)
}

fn words(report: &StorageReport) -> String {
    text(own_reports::storage::finished(report.clone()))
}

#[test]
fn exact_native_bytes_and_unknown_used_space_keep_the_same_shared_interpretation_without_sql_or_disk_claims() {
    let text = words(&report(StorageCase::Unknown));
    assert!(text.contains("9007199254740993"));
    assert!(text.contains(&t!("ui.memory_failures.not_reported")));
    assert!(!text.contains("fixture.invalid"));
    assert!(!text.contains("ALTER DATABASE"));
}

#[test]
fn file_summary_cli_reuses_the_canonical_census_before_entry_limits_without_reformatting_native_values_as_floats() {
    for case in [
        StorageCase::FileCensus,
        StorageCase::FileCensusUnknownUsage,
        StorageCase::FileCensusPartial,
        StorageCase::FileCensusDenied,
        StorageCase::FileCensusLogDenied,
        StorageCase::FileCensusLarge,
    ] {
        let report = report(case);
        assert_storage_file_summary(&report, case);
        let output = words(&report);
        let summary = report.file_summary.as_ref().unwrap();
        assert!(output.contains(&summary.title) && output.contains(&summary.summary));
        for field in &summary.fields {
            assert!(
                output.contains(&field.value.clone().unwrap_or_else(|| t!("ui.memory_failures.not_reported"))),
                "{case:?}: {}",
                field.key
            );
        }
        assert!(!output.contains("fixture.invalid") && !output.contains("ALTER DATABASE"));
        if case == StorageCase::FileCensusLarge {
            assert!(output.contains("5277655810867200"));
        }
    }
}

#[test]
fn native_original_database_label_is_escaped_only_for_human_output_without_changing_canonical_json() {
    let (mut source, mut rows) = storage_evidence(StorageCase::FileCensus);
    let label = "original\n\u{1b}😀";
    let CollectionTarget::Database(database) = &mut source.target else { unreachable!() };
    database.database = label.into();
    for row in &mut rows {
        let TelemetryRecord::Operational(row) = row else { unreachable!() };
        match &mut row.body {
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlOperationalSpace(space),
            )) => space.database = Some(label.into()),
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlDatabaseFile(file),
            )) => file.database = label.into(),
            _ => unreachable!(),
        }
    }
    let report = own_reports::storage::explained(&source, &rows);
    let original = serde_json::to_value(&report).unwrap();
    let output = words(&report);
    assert!(output.contains("original\\n\\u{1b}😀"));
    assert!(!output.contains(label));
    assert_eq!(serde_json::to_value(&report).unwrap(), original);
}
