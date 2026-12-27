use super::fixture::{DATABASE, PHYSICAL, authority_replies, azure_row, metadata_row, msdb_row, reader};
use crate::backup_history as contract;
use crate::backup_history::reads::{Authority, metadata, read};
use crate::backup_history::{
    MssqlBackupHistoryObservation, MssqlBackupHistoryProfile, MssqlBackupRecord, MssqlBackupType,
};
use crate::row::{Val, replace};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::{Error, ErrorCode, UtcInstant};
use culprit_protocol::CollectionStop;

async fn held(edition: i64) -> Authority {
    Authority::read(&mut reader(authority_replies(edition, "2020-01-01T06:00:00Z")), "fixture.invalid", 1433)
        .await
        .unwrap()
}
#[tokio::test]
async fn one_native_decoder_preserves_all_azure_fields_and_exact_msdb_numeric_units() {
    for edition in [3, 5, 8] {
        let authority = held(edition).await;
        let mut io = reader(vec![
            Ok(vec![metadata_row(edition, "2020-01-01T06:00:00Z")]),
            Ok(vec![if edition == 5 { azure_row() } else { msdb_row() }]),
        ]);
        let metadata = metadata(&mut io, &authority).await.unwrap();
        let points = read(&mut io, &authority, &metadata, 64).await.unwrap();
        assert_eq!(io.inner.calls[1].limit, 65);
        assert!(matches!(io.inner.calls[1].parameters[0], SqlParameter::Integer(65)));
        let witness = metadata.witness(&authority, authority.at(), "2020-01-01T06:00:01Z").unwrap();
        assert_eq!(witness.retained_prefix(&points, 64).unwrap(), points.as_slice());
        match &points[0].record {
            MssqlBackupRecord::AzureSqlDatabase(row) => {
                assert_eq!(row.logical_database_id, DATABASE);
                assert_eq!(row.logical_database_name, "historical-db-name");
                assert_eq!(row.physical_database_name, "native-physical");
                assert_eq!(row.logical_server_name, "native-server");
                assert_eq!(row.started_without_offset, "2019-12-31T21:00:00.1234567");
                assert_eq!(row.finished_without_offset, "2019-12-31T21:01:00.7654321");
                assert_eq!(row.backup_type, MssqlBackupType::DifferentialDatabase);
                assert!(!row.in_retention);
            }
            MssqlBackupRecord::Msdb(row) => {
                assert_eq!(row.size_bytes.as_deref(), Some("18446744073709551616"));
                assert_eq!(row.lsns.first.as_deref(), Some("9999999999999999999999999"));
                assert_eq!(row.started_without_offset.as_deref(), Some("2019-12-31T21:00:00.1230000"));
                assert_eq!(row.finished_without_offset, None);
                assert_eq!(row.time_zone_quarter_hours, Some(127));
                assert_eq!(row.initiator_user_name.as_deref(), Some("historical-user"));
                assert_eq!(row.flags.checksums, Some(false));
            }
        }
    }
}
/// The views about the running server need a right that a login of one database lacks.
#[tokio::test]
async fn a_server_that_refuses_to_say_when_it_started_is_a_missing_right_and_not_another_server() {
    for (code, permission) in [(ErrorCode::PermissionDenied, true), (ErrorCode::NotFound, false)] {
        let mut replies = authority_replies(3, "2020-01-01T06:00:00Z");
        replies[2] = Err(ReadError::Source(Error::new(code, "refused")));
        let refused = Authority::read(&mut reader(replies), "fixture.invalid", 1433).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceUnavailable);
        assert_eq!(refused.code == ErrorCode::PermissionDenied, permission, "{refused:?}");
    }
}
#[tokio::test]
async fn ambiguous_foreign_or_unknown_frame_authority_is_not_repaired_by_final_metadata() {
    for (edition, field, value) in [
        (3, "selected_database_id", Val::Int(8)),
        (3, "selected_database_guid", Val::Text(PHYSICAL.into())),
        (3, "selected_recovery_fork_guid", Val::Text(PHYSICAL.into())),
        (3, "updateability", Val::Null),
        (5, "native_identity_rows", Val::Int(2)),
        (5, "incarnation", Val::Text(PHYSICAL.into())),
        (5, "physical_incarnation", Val::Text(DATABASE.into())),
    ] {
        let authority = held(edition).await;
        let row = if edition == 5 { azure_row() } else { msdb_row() };
        let mut io = reader(vec![
            Ok(vec![metadata_row(edition, "2020-01-01T06:00:00Z")]),
            Ok(vec![replace(&row, &[(field, value)])]),
        ]);
        let metadata = metadata(&mut io, &authority).await.unwrap();
        assert!(read(&mut io, &authority, &metadata, 64).await.is_err(), "{edition}/{field}");
        assert_eq!(io.queries(), 2);
    }
}
#[tokio::test]
async fn duplicate_native_keys_and_malformed_nullable_payloads_are_not_healthy_empty() {
    let authority = held(3).await;
    for (field, value) in [
        ("backup_set_uuid", Val::Text("not-a-guid".into())),
        ("time_zone", Val::Float(0.25)),
        ("first_lsn", Val::Float(9.0)),
        ("is_copy_only", Val::Int(2)),
        ("started_without_offset", Val::Text("2020-01-01T00:00:00Z".into())),
    ] {
        let mut io = reader(vec![
            Ok(vec![metadata_row(3, "2020-01-01T06:00:00Z")]),
            Ok(vec![replace(&msdb_row(), &[(field, value)])]),
        ]);
        let metadata = metadata(&mut io, &authority).await.unwrap();
        assert!(read(&mut io, &authority, &metadata, 64).await.is_err(), "{field}");
    }
    let mut io = reader(vec![Ok(vec![metadata_row(3, "2020-01-01T06:00:00Z")]), Ok(vec![msdb_row(), msdb_row()])]);
    let metadata = metadata(&mut io, &authority).await.unwrap();
    assert!(read(&mut io, &authority, &metadata, 64).await.is_err());
}
#[tokio::test]
async fn actual_layout_and_deployment_facts_control_availability_without_reading_history() {
    let azure = held(5).await;
    for tier in [Some("Hyperscale"), Some("future-tier"), None] {
        let row = replace(
            &metadata_row(5, "2020-01-01T06:00:00Z"),
            &[("database_edition", tier.map(|tier| Val::Text(tier.into())).unwrap_or(Val::Null))],
        );
        let mut io = reader(vec![Ok(vec![row])]);
        let metadata = metadata(&mut io, &azure).await.unwrap();
        assert!(metadata.witness(&azure, azure.at(), &metadata.observed_at).unwrap().require_layout().is_err());
        assert_eq!(metadata.scope.hyperscale, if tier == Some("Hyperscale") { Some(true) } else { None });
        assert!(read(&mut io, &azure, &metadata, 64).await.is_err());
        assert_eq!(io.queries(), 1);
    }
    let local = held(3).await;
    let mut io =
        reader(vec![Ok(vec![replace(&metadata_row(3, "2020-01-01T06:00:00Z"), &[("layout_available", Val::Int(0))])])]);
    let metadata = metadata(&mut io, &local).await.unwrap();
    assert!(metadata.witness(&local, local.at(), &metadata.observed_at).unwrap().require_layout().is_err());
    assert_eq!(io.queries(), 1);
}
#[test]
fn history_sql_is_selected_native_catalog_only_and_keeps_one_bounded_result_set() {
    for profile in [
        MssqlBackupHistoryProfile::AzureSqlDatabase,
        MssqlBackupHistoryProfile::SqlServerMsdb,
        MssqlBackupHistoryProfile::ManagedInstanceMsdb,
    ] {
        let sql = contract::history_sql(profile);
        assert!(sql.contains("SELECT TOP(@P1) /* culprit */"));
        assert!(sql.ends_with("OPTION(MAXDOP 1)"));
        let layout = contract::metadata_sql(profile);
        assert!(layout.contains("c.precision<>expected.native_precision"));
        if profile != MssqlBackupHistoryProfile::AzureSqlDatabase {
            assert!(layout.contains("(N'backup_size',108,0,20)"));
            assert!(layout.contains("(N'first_lsn',108,0,25)"));
            assert!(sql.contains("CONVERT(varchar(40),b.first_lsn)"));
        }
        assert_eq!(sql.matches("AS selected_database_id").count(), 1);
        for forbidden in [
            "backupmedia",
            "backupfile",
            "physical_device",
            "dm_exec_sql",
            "RESTORE ",
            "BACKUP DATABASE",
            "CREATE ",
            "DROP ",
            "COUNT(*)",
            "sys.databases",
        ] {
            assert!(!sql.contains(forbidden), "{profile:?}: {forbidden}");
        }
        if profile == MssqlBackupHistoryProfile::AzureSqlDatabase {
            assert!(sql.contains("WHERE b.logical_database_id=CONVERT(uniqueidentifier,@P2)"));
            assert!(sql.contains("SELECT TOP(2)"));
        } else {
            assert!(sql.contains("WHERE b.database_guid=CONVERT(uniqueidentifier,@P2) AND b.database_name=@P3"));
            assert!(sql.contains("ORDER BY b.backup_set_id DESC"));
            assert!(!sql.contains("JOIN"));
        }
    }
}

#[tokio::test]
async fn retained_backup_point_requires_the_completed_native_layout_and_clock() {
    let authority = held(3).await;
    let mut io = reader(vec![Ok(vec![metadata_row(3, "2020-01-01T06:00:00Z")]), Ok(vec![msdb_row()])]);
    let metadata = metadata(&mut io, &authority).await.unwrap();
    let mut rows = read(&mut io, &authority, &metadata, 64).await.unwrap();
    let row = rows.pop().unwrap();
    let witness = metadata.witness(&authority, authority.at(), "2020-01-01T06:00:01Z").unwrap();
    let point = witness.into_original(row.clone(), &metadata.scope, 1).unwrap();
    assert_eq!(point.observed_at, "2020-01-01T06:00:00.500000000Z");
    assert_eq!(point.record, row.record);
    assert_eq!(
        serde_json::from_slice::<MssqlBackupHistoryObservation>(&serde_json::to_vec(&point).unwrap()).unwrap(),
        point
    );

    let mut wrong_profile = metadata.scope.clone();
    wrong_profile.profile = MssqlBackupHistoryProfile::ManagedInstanceMsdb;
    let err = witness.into_original(row.clone(), &wrong_profile, 1).unwrap_err();
    assert_eq!(CollectionStop::from_error(&err), CollectionStop::SourceChanged);

    let mut late = row;
    late.observed_at = UtcInstant::parse("2020-01-01T06:00:02Z").unwrap();
    let err = witness.into_original(late, &metadata.scope, 1).unwrap_err();
    assert_eq!(CollectionStop::from_error(&err), CollectionStop::SourceChanged);
}
