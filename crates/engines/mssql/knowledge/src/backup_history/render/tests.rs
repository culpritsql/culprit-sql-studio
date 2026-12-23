//! What the backups that SQL Server remembers say, and when the server couldn't show them.
use super::*;
use culprit_model::{DatabaseIdentity, NativeIdentity};
use culprit_mssql_portable::reports::backup::{MssqlAzureSqlBackup, MssqlBackupType};

fn context() -> NativeReadContext {
    let mut database = DatabaseIdentity::server(ID, "original", "original.invalid", 1433, None);
    database.incarnation = Some("10000000-0000-0000-0000-000000000001".into());
    NativeReadContext {
        target: database.into(),
        partition: SourcePartition::Target,
        observed_from: "2020-01-01T00:00:00Z".into(),
        observed_until: "2020-01-01T00:00:01Z".into(),
        database_writable: Some(true),
    }
}

fn scope() -> MssqlBackupHistoryScope {
    MssqlBackupHistoryScope {
        profile: MssqlBackupHistoryProfile::AzureSqlDatabase,
        database_id: 7,
        native_database: NativeIdentity::new("10000000-0000-0000-0000-000000000001")
            .qualified("kind", "azure-sql-logical-database")
            .qualified("physical_database_guid", "physical-guid"),
        hyperscale: Some(false),
    }
}

fn backup() -> MssqlBackupHistoryObservation {
    MssqlBackupHistoryObservation {
        context: context(),
        scope: scope(),
        observed_at: "2020-01-01T00:00:00.5Z".into(),
        position: 1,
        record: MssqlBackupRecord::AzureSqlDatabase(Box::new(MssqlAzureSqlBackup {
            backup_file_id: "20000000-0000-0000-0000-000000000002".into(),
            logical_database_id: "10000000-0000-0000-0000-000000000001".into(),
            physical_database_name: "native-physical".into(),
            logical_server_name: "native-server".into(),
            logical_database_name: "historical-name".into(),
            started_without_offset: "2019-12-31T20:00:00.1234567".into(),
            finished_without_offset: "2019-12-31T20:01:00.7654321".into(),
            backup_type: MssqlBackupType::Database,
            in_retention: false,
        })),
    }
}

fn report(
    scope: &MssqlBackupHistoryScope,
    coverage: &StateSourceCoverage,
    rows: &[&MssqlBackupHistoryObservation],
    read_complete: bool,
) -> Result<BackupHistoryReport> {
    let keys = rows.iter().map(|row| row.key().unwrap()).collect::<Vec<_>>();
    let rows = keys.iter().zip(rows).map(|(key, row)| Ok((key.as_str(), *row)));
    BackupHistoryRead::from_original(context(), scope, coverage)?.explain(rows, read_complete)
}

#[test]
fn empty_partial_denied_and_hyperscale_keep_distinct_native_qualifications() {
    for state in ["empty", "warehouse-gap", "denied", "hyperscale", "unknown-tier"] {
        let mut scope = scope();
        let mut coverage = StateSourceCoverage::observed(SOURCE.into(), 1, false);
        if state != "warehouse-gap" {
            coverage.records = 0;
        }
        if matches!(state, "denied" | "hyperscale" | "unknown-tier") {
            coverage = StateSourceCoverage::unavailable(
                SOURCE.into(),
                if state == "denied" { ErrorCode::PermissionDenied } else { ErrorCode::Unsupported },
                None,
            );
        }
        if state == "hyperscale" {
            scope.hyperscale = Some(true);
        } else if state == "unknown-tier" {
            scope.hyperscale = None;
        }
        let report = report(&scope, &coverage, &[], state != "warehouse-gap").unwrap();
        assert!(report.entries.is_empty());
        assert_eq!(
            report.source_state,
            if matches!(state, "denied" | "hyperscale" | "unknown-tier") {
                SourceState::Unavailable
            } else {
                SourceState::Partial
            }
        );
        assert_eq!(
            report.summary,
            if report.source_state == SourceState::Unavailable {
                t!("view.backup_history.summary.unavailable")
            } else {
                t!("view.backup_history.summary.empty")
            }
        );
        let qualifier = match state {
            "warehouse-gap" => Some(t!("view.backup_history.limit.partial")),
            "denied" => Some(t!("view.backup_history.limit.permission")),
            "hyperscale" => Some(t!("view.backup_history.limit.hyperscale")),
            "unknown-tier" => Some(t!("view.backup_history.limit.deployment")),
            _ => None,
        };
        if let Some(qualifier) = qualifier {
            assert!(report.limitations.contains(&qualifier));
        }
    }
}

#[test]
fn only_the_backups_of_this_read_are_reported_and_none_may_be_missing() {
    let one = StateSourceCoverage::observed(SOURCE.into(), 1, false);
    let row = backup();
    assert_eq!(report(&scope(), &one, &[&row], true).unwrap().entries.len(), 1);
    assert!(report(&scope(), &one, &[], true).is_err(), "a row is missing");
    let mut another = backup();
    another.scope.database_id = 8;
    assert!(report(&scope(), &one, &[&another], true).is_err(), "a backup of another database");
    let two = StateSourceCoverage::observed(SOURCE.into(), 2, false);
    assert!(report(&scope(), &two, &[&row, &row], true).is_err(), "the same backup twice");
    let hyperscale = MssqlBackupHistoryScope { hyperscale: Some(true), ..scope() };
    assert!(report(&hyperscale, &one, &[], false).is_err(), "Hyperscale keeps no such history");
}
