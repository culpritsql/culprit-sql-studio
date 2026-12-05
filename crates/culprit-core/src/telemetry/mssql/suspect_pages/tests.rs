use super::*;
use crate::telemetry::MssqlDataset;
fn native() -> NativeIdentity {
    NativeIdentity::new("7")
        .qualified("kind", "sql-server-local-database-recovery-epoch")
        .qualified("database_created_without_offset", "2019-01-01T00:00:00.0000000")
        .qualified("database_file_guid", "private-file")
        .qualified("database_guid", "private-database")
        .qualified("recovery_fork_guid", "private-fork")
        .qualified("instance_epoch", "private-process")
}
fn fixture_source() -> CollectionDescription {
    let native = native();
    CollectionDescription {
        target: crate::DatabaseIdentity::server(crate::engine_ids::MSSQL, "shop", "fixture.invalid", 1433, None).into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: crate::engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("private-machine"),
                native: NativeIdentity::new("private-member"),
            }),
            epoch: Some(native.key().unwrap()),
        },
        source: "suspect-page-history-state".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Mssql(MssqlDataset::SuspectPages),
                observed_from: "2020-01-01T00:00:00Z".into(),
                observed_until: "2020-01-01T00:00:01Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(crate::source_id::SUSPECT_PAGES.into(), 1)],
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::SuspectPagesScope {
                native_database: Box::new(native),
                database_writable: true,
            }),
        ),
    }
}
fn point() -> MssqlSuspectPageHistory {
    MssqlSuspectPageHistory {
        database: "shop".into(),
        native_database_id: "7".into(),
        observed_at: "2020-01-01T00:00:00.5000000Z".into(),
        database_writable: Some(true),
        count: "0".into(),
        retained_rows: "3".into(),
        last_reported_time_without_offset: None,
        reset: crate::ResetMarker::Unknown,
    }
}
fn row(point: MssqlSuspectPageHistory) -> crate::Observation {
    crate::Observation::sample(
        crate::source_id::SUSPECT_PAGES,
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::SuspectPageHistory(
            Box::new(point),
        ))),
    )
}
#[test]
fn retained_repaired_rows_are_distinct_from_active_errors_and_bind_one_original_id() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = fixture_source();
    let row = row(point());
    assert!(row.is_valid());
    let read = SuspectPageHistoryRead::from_source(&source, &[&row], true).unwrap();
    assert_eq!(read.observation.as_ref().unwrap().active_count(), Some(0));
    assert_eq!(read.observation.as_ref().unwrap().retained_count(), Some(3));
    assert!(source.partition_is_consistent());
    let record = TelemetryRecord::Operational(row);
    ExportedRecord::new_in(
        &source,
        &CaptureIdentity { observation_id: "original".into(), revision: None },
        record,
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
}
#[test]
fn foreign_ids_roles_source_families_clocks_and_missing_epochs_cannot_acquire_original_authority() {
    let roster = culprit_portable_roster::builtin_roster();
    for change in ["id", "database", "clock", "role", "source", "dataset", "member", "epoch", "vendor"] {
        let mut source = fixture_source();
        let mut value = point();
        match change {
            "id" => value.native_database_id = "8".into(),
            "database" => value.database = "other".into(),
            "clock" => value.observed_at = "2020-01-01T00:00:02Z".into(),
            "role" => value.database_writable = Some(false),
            "member" => {
                source.partition = SourcePartition::InstanceLocal { member: None, epoch: Some(native().key().unwrap()) }
            }
            "epoch" => {
                if let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition {
                    *epoch = Some(digest(b"other-process"))
                }
            }
            "vendor" => {
                let CollectionTarget::Database(database) = &mut source.target else { unreachable!() };
                database.engine = crate::engine_ids::POSTGRES;
                if let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition {
                    member.engine = crate::engine_ids::POSTGRES;
                }
            }
            "dataset" => {
                let SourceObservation::Snapshot {
                    snapshot,
                    header: None,
                    scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::SuspectPagesScope { .. })),
                } = &mut source.observation
                else {
                    unreachable!()
                };
                snapshot.dataset = SnapshotDataset::Operational;
            }
            _ => {}
        }
        let mut row = row(value);
        if change == "source" {
            row.source = crate::source_id::LOG_CAPACITY.into();
        }
        assert!(
            ExportedRecord::new_in(
                &source,
                &CaptureIdentity { observation_id: "original".into(), revision: None },
                TelemetryRecord::Operational(row),
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .is_err(),
            "{change}"
        );
    }
}
#[test]
fn null_or_absent_history_is_unknown_and_duplicate_or_impossible_counts_are_rejected() {
    let mut source = fixture_source();
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::SuspectPagesScope { .. })),
    } = &mut source.observation
    else {
        unreachable!()
    };
    snapshot.records = 0;
    snapshot.sources[0] = StateSourceCoverage::unavailable(
        crate::source_id::SUSPECT_PAGES.into(),
        crate::ErrorCode::PermissionDenied,
        None,
    );
    let read = SuspectPageHistoryRead::from_source(&source, &[], true).unwrap();
    assert!(read.observation.is_none());
    let source = fixture_source();
    let row = row(point());
    assert!(SuspectPageHistoryRead::from_source(&source, &[&row, &row], true).is_err());
    for counts in [("4", "3"), ("-1", "3"), ("01", "3"), ("0", "9223372036854775808")] {
        let mut point = point();
        point.count = counts.0.into();
        point.retained_rows = counts.1.into();
        assert!(!point.is_valid());
    }
}
fn scan_read(target: crate::DatabaseIdentity) -> SuspectPageHistoryRead {
    let source = fixture_source();
    let row = row(point());
    let mut read = SuspectPageHistoryRead::from_source(&source, &[&row], true).unwrap();
    let (observed_from, observed_until) = read.context.bounds();
    read.context = ObservationReadContext::Collector {
        observed_from: observed_from.into(),
        observed_until: observed_until.into(),
    };
    read.observation.as_mut().unwrap().database = target.database.clone();
    read.target = target.into();
    read
}

#[test]
fn sharing_withdraws_the_entire_original_history_and_is_idempotent() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    let read = scan_read(snapshot.identity.clone().unwrap()).declared_scan().unwrap();
    snapshot.set_mssql_suspect_pages(Some(read)).unwrap();
    snapshot.sources.clear();
    let redacted = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    assert!(redacted.mssql_suspect_pages().is_none());
    let source = redacted.sources.iter().find(|source| source.source == crate::source_id::SUSPECT_PAGES).unwrap();
    assert_eq!(source.state, SourceState::Unavailable);
    let json = serde_json::to_value(&redacted).unwrap();
    assert_eq!(
        json,
        serde_json::to_value(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &redacted)).unwrap()
        )
        .unwrap()
    );
    assert!(!json.to_string().contains("private-process"));
}

#[test]
fn format_65_preserves_a_native_suspect_pages_witness() {
    let mut draft: crate::SnapshotDraft =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    let read = scan_read(draft.identity.clone().unwrap()).declared_scan().unwrap();
    draft.set_mssql_suspect_pages(Some(read.clone())).unwrap();

    let pair = draft.checked_pair().unwrap();
    let flat = serde_json::to_value(&pair).unwrap();
    assert_eq!(flat["format"], 65);
    assert_eq!(flat["suspect_pages"], serde_json::to_value(&read).unwrap());
    assert!(flat.get("native").is_none());
    let decoded: crate::Snapshot = serde_json::from_value(flat.clone()).unwrap();
    assert_eq!(decoded.mssql_suspect_pages(), Some(&read));
    assert_eq!(serde_json::to_value(decoded).unwrap(), flat);

    let mut bad = flat.clone();
    bad["suspect_pages"]["rows"][0]["row"]["database"] = serde_json::json!("unrelated");
    assert!(serde_json::from_value::<crate::Snapshot>(bad).is_err());
    let mut cleared: crate::Snapshot = serde_json::from_value(flat).unwrap();
    cleared.clear_mssql_suspect_pages();
    assert!(serde_json::to_value(cleared).unwrap().get("suspect_pages").is_none());
}
