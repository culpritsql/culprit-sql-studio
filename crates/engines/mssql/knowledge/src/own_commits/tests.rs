use super::*;
use crate::operations::transactions::MssqlCleanupHorizon;
use culprit_model::i18n::ReportText;
use serde_json::{Value, json};

type Fact = MssqlFact<(), (), ()>;

fn fact(kind: &str, data: Value) -> Fact {
    serde_json::from_value(json!({"kind": kind, "data": data})).unwrap()
}

fn transaction(log_records: u64) -> Fact {
    let transaction = json!({
        "session": {"id": "42", "generation": "login"}, "transaction": {"id": "7", "generation": "begin"},
        "observed_time_without_offset": "2020-01-01T08:00:00.000", "log_record_count": log_records.to_string(),
        "log_bytes_used": "0", "row_version_participant": false
    });
    Fact::MssqlCleanupHorizon(MssqlCleanupHorizon {
        oldest_confirmed: Some(serde_json::from_value(transaction).unwrap()),
        oldest_unattributed_versioning: None,
    })
}

fn catalog_file(native_type: &str) -> Fact {
    fact(
        "mssql-database-file",
        json!({
            "native_object": "sys.database_files", "kind": "log", "size_basis": "allocated",
            "page_size_bytes": 8192, "observed_at": "2026-03-01T10:00:00Z", "database": "app",
            "native_database_id": "7", "file_id": "2", "file_guid": null, "native_type": native_type,
            "type_description": "LOG", "native_state": "0", "state_description": "ONLINE",
            "data_space_id": "0", "logical_name": "app_log", "size_pages": "1024", "maximum_size_pages": "-1",
            "growth": "8192", "growth_is_percent": false, "is_read_only": false, "filegroup_read_only": null,
            "is_sparse": false, "database_is_snapshot": false, "used_pages": null
        }),
    )
}

fn file_io(kind: &str) -> Fact {
    let mut row: Value =
        serde_json::from_str(include_str!("../../../../../../fixtures/retained/file_io_row.json")).unwrap();
    let mut own = row["data"]["body"]["data"]["fact"].take();
    own["data"]["kind"] = json!(kind);
    serde_json::from_value(own).unwrap()
}

#[test]
fn only_a_transaction_that_wrote_to_the_log_is_about_it() {
    assert!(transaction(0).commit_row().is_none());
    let writer = transaction(3);
    let Some(CommitRow::Own(row)) = writer.commit_row() else { panic!("a transaction with log records") };
    assert!(matches!(&*row, Fact::MssqlCleanupTransaction(_)), "{row:?}");
    let said = row.commit_words().unwrap();
    assert_eq!(said.summary, ReportText::from(message!("view.commit_pipeline.context.transaction")));
    assert!(said.limitation.is_none() && writer.commit_words().is_none());
}

#[test]
fn only_files_with_the_log_in_them_are_rows_of_the_report() {
    assert!(matches!(file_io("log").commit_row(), Some(CommitRow::FileIo(_))));
    assert!(file_io("data").commit_row().is_none());
    let log = catalog_file("1");
    assert!(matches!(log.commit_row(), Some(CommitRow::Own(row)) if *row == log));
    assert!(log.commit_words().unwrap().limitation.is_none());
    assert!(catalog_file("0").commit_row().is_none());
}

#[test]
fn only_the_space_of_the_transaction_log_is_a_row_of_the_report() {
    let space = |kind: &str, scope: &str, population: &str| {
        fact(
            "operational-space",
            json!({
                "kind": kind, "scope": scope, "population": population, "observed_at": "2026-03-01T10:00:00Z",
                "database": (scope == "database").then_some("app"), "native_name": null, "total_bytes": "1048576",
                "used_bytes": "1024", "limit_bytes": null, "growth_enabled": null, "reuse_wait": null, "parts": []
            }),
        )
    };
    let log = space("log", "database", "database-transaction-log");
    assert!(matches!(log.commit_row(), Some(CommitRow::Own(row)) if *row == log));
    let said = log.commit_words().unwrap();
    assert_eq!(said.summary, ReportText::from(message!("view.commit_pipeline.context.allocation")));
    assert!(said.limitation.is_none());
    for other in [
        space("data", "database", "writable-online-data-filegroups"),
        space("temp", "server", "shared-tempdb-data-files"),
    ] {
        assert!(other.commit_row().is_none(), "{other:?}");
    }
}

#[test]
fn a_configured_limit_says_that_nobody_measured_whether_it_was_reached() {
    let limits = fact(
        "configured-log-rate-limits",
        json!({"database_id": "7", "database_incarnation": "logical", "instance_bytes_per_second": "1048576"}),
    );
    assert!(matches!(limits.commit_row(), Some(CommitRow::Own(row)) if *row == limits));
    let limitation = limits.commit_words().unwrap().limitation.unwrap();
    assert_eq!(limitation, ReportText::from(message!("view.commit_pipeline.context.configuration_limit")));
}
