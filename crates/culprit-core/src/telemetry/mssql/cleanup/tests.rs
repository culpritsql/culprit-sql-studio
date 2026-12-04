use super::*;

fn captured() -> CleanupSnapshot {
    CleanupSnapshot {
        source: "native cleanup".into(),
        observed_from: "2026-11-13T10:00:00Z".into(),
        observed_until: "2026-11-13T10:00:01Z".into(),
        observations: vec![crate::Observation::sample(
            "native cleanup",
            "oldest-cleanup-transaction",
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlCleanupHorizon(MssqlCleanupHorizon {
                    oldest_confirmed: None,
                    oldest_unattributed_versioning: None,
                }),
            )),
        )],
    }
}

#[test]
fn each_native_cleanup_source_roundtrips_its_own_read_bounds_and_original_key() {
    let value = captured();
    assert!(value.is_valid());
    let restored: CleanupSnapshot = serde_json::from_value(serde_json::to_value(&value).unwrap()).unwrap();
    assert_eq!(restored, value);
    let mut other = value.clone();
    other.observed_from = "2026-11-13T10:00:02Z".into();
    other.observed_until = "2026-11-13T10:00:03Z".into();
    assert!(other.is_valid(), "another source's later read does not authorize an atomic join");
    assert_eq!(other.observations, value.observations);
}

#[test]
fn cleanup_snapshots_reject_foreign_sources_duplicates_and_invalid_read_clocks() {
    let original = captured();
    let mut wrong = original.clone();
    wrong.observations[0].source = "different source".into();
    assert!(wrong.observations[0].is_valid());
    assert!(!wrong.is_valid());
    wrong = original.clone();
    wrong.observations.push(wrong.observations[0].clone());
    assert!(!wrong.is_valid());
    wrong = original.clone();
    wrong.observed_until = "2026-11-13T09:59:59Z".into();
    assert!(!wrong.is_valid());
    wrong = original;
    wrong.observed_from = "2026-11-13T10:00:00".into();
    assert!(!wrong.is_valid());
}

#[test]
fn bounded_empty_cleanup_points_do_not_authorize_unrelated_operational_facts() {
    let mut captured = captured();
    captured.observations = vec![captured.observations[0].clone(); MAX_CLEANUP_OBSERVATIONS + 1];
    assert!(!captured.is_valid());
    captured.observations.clear();
    assert!(captured.is_valid(), "source outcomes still determine empty, failed or unavailable coverage");
    let sample = NativeCounterSample::gauge(
        "bytes",
        0,
        CounterUnit::Bytes,
        crate::MeasurementScope::Database,
        "unrelated",
        "bytes",
    );
    captured.observations.push(crate::Observation::sample(
        captured.source.clone(),
        sample.key.clone(),
        crate::ObservationBody::CounterSample(sample),
    ));
    assert!(captured.observations[0].is_valid());
    assert!(!captured.is_valid(), "an arbitrary native counter does not establish a cleanup mechanism");
}

fn transaction(log_records: &str, maintenance: Option<MssqlMaintenanceCommand>) -> MssqlCleanupTransaction {
    let identity = |id: &str| NativeActivityIdentity { id: id.into(), generation: "2026-11-13T09:00:00.000".into() };
    MssqlCleanupTransaction {
        session: identity("57"),
        transaction: identity("7745325"),
        observed_time_without_offset: "2026-11-13T10:00:00.000".into(),
        age_seconds: Some("3600".into()),
        program: None,
        native_status: Some("running".into()),
        log_record_count: Some(log_records.into()),
        log_bytes_used: Some("0".into()),
        begin_lsn: None,
        row_version_participant: false,
        snapshot_isolation: None,
        transaction_sequence_number: None,
        versioning_age_seconds: None,
        maintenance,
    }
}

#[test]
fn a_shrink_batch_is_database_evidence_without_logged_work_and_other_zero_log_rows_are_not() {
    let batch = transaction("0", Some(MssqlMaintenanceCommand::ShrinkFile));
    assert!(batch.is_valid() && batch.has_database_evidence());
    let read_only = transaction("0", None);
    assert!(!read_only.is_valid() && !read_only.has_database_evidence());
}

#[test]
fn captures_without_a_maintenance_command_keep_their_original_serialization() {
    let logged = transaction("12", None);
    let value = serde_json::to_value(&logged).unwrap();
    assert!(value.get("maintenance").is_none(), "an absent command adds no field to existing receipts");
    let restored: MssqlCleanupTransaction = serde_json::from_value(value).unwrap();
    assert_eq!(restored, logged);
    let batch = serde_json::to_value(transaction("0", Some(MssqlMaintenanceCommand::ShrinkFile))).unwrap();
    assert_eq!(batch["maintenance"], "shrink_file");
}
