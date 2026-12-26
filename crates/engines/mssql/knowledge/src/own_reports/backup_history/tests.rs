use super::super::tests::{context, redacted_policy};
use super::*;
use culprit_model::{NativeIdentity, SourceState, StateSourceCoverage, message};
use culprit_mssql_portable::reports::backup::{
    MssqlAzureSqlBackup, MssqlBackupHistoryProfile, MssqlBackupHistoryScope, MssqlBackupType,
};

const DATABASE_ID: &str = "10000000-0000-0000-0000-000000000001";

fn report(entries: usize) -> BackupHistoryReport {
    let backup = MssqlAzureSqlBackup {
        backup_file_id: "20000000-0000-0000-0000-000000000002".into(),
        logical_database_id: DATABASE_ID.into(),
        physical_database_name: "physical".into(),
        logical_server_name: "server".into(),
        logical_database_name: "Server=db;Password=hunter22".into(),
        started_without_offset: "2019-12-31T20:00:00.1234567".into(),
        finished_without_offset: "2019-12-31T20:01:00.7654321".into(),
        backup_type: MssqlBackupType::Database,
        in_retention: false,
    };
    let entry = BackupHistoryEntry {
        observation_key: "private-original-reference".into(),
        observed_at: "2020-01-01T00:00:00.5Z".into(),
        native: MssqlBackupRecord::AzureSqlDatabase(Box::new(backup)),
        title: "Database backup".into(),
        explanation: "Recorded".into(),
        investigation: "Look".into(),
        verify: "Check".into(),
    };
    BackupHistoryReport {
        context: context(),
        scope: MssqlBackupHistoryScope {
            profile: MssqlBackupHistoryProfile::AzureSqlDatabase,
            database_id: 7,
            native_database: NativeIdentity::new(DATABASE_ID),
            hyperscale: Some(false),
        },
        source: StateSourceCoverage::observed(crate::backup_history::SOURCE.into(), entries as u32, false),
        source_state: SourceState::Partial,
        read_complete: true,
        title: message!("view.backup_history.title").into(),
        summary: "Recorded".into(),
        limitations: vec![],
        entries: vec![entry; entries],
    }
}

#[test]
fn an_answer_has_the_clocks_and_names_of_five_backups_and_no_id_of_a_database() {
    let value = shown(&report(ENTRY_LIMIT + 2), redacted_policy());
    assert_eq!(value["entries"].as_array().unwrap().len(), ENTRY_LIMIT);
    assert_eq!(value["entries_omitted"], 2);
    let record = &value["entries"][0]["native_record"];
    assert_eq!(record["finished_without_offset"], "2019-12-31T20:01:00.7654321");
    assert_eq!(record["logical_server_name"], "server");
    assert_eq!(value["native_source"]["complete_scope"], false);
    for hidden in [DATABASE_ID, "20000000-0000", "private-original-reference", "private-host.invalid", "hunter22"] {
        assert!(!value.to_string().contains(hidden), "{hidden}");
    }
}
