use crate::catalog::database_properties::{
    DatabasePropertiesObservation, DatabasePropertyCode, DatabasePropertyCodeKind, DatabasePropertyState,
    MssqlDatabaseReplicaRole, MssqlDatabaseReplicaRoleUnavailable,
};

fn point() -> DatabasePropertiesObservation {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../fixtures/database-properties.native.json"
    )))
    .unwrap()
}

#[test]
fn catalog_read_only_and_connected_updateability_are_independent_and_native_text_does_not_supply_codes() {
    let mut point = point();
    point.updateability = Some("READ_ONLY".into());
    assert!(point.is_valid());
    assert_eq!(point.catalog_read_only, Some(false));
    assert_eq!(point.writable(), Some(false));
    assert!(point.is_readable_replica());
    for (catalog_read_only, updateability) in
        [(Some(true), "READ_ONLY"), (None, "READ_ONLY"), (Some(false), "READ_WRITE")]
    {
        let updateability = Some(updateability.to_owned());
        let other = DatabasePropertiesObservation { catalog_read_only, updateability, ..point.clone() };
        assert!(!other.is_readable_replica(), "{catalog_read_only:?}");
    }
    point.catalog_state.code = Some(255);
    assert_eq!(point.catalog_state.description.as_deref(), Some("ONLINE"));
    assert_eq!(point.state(DatabasePropertyCodeKind::CatalogState), None);
    point.snapshot_isolation.code = None;
    assert_eq!(point.state(DatabasePropertyCodeKind::SnapshotIsolation), None);
    point.updateability = Some("FUTURE_NATIVE_VALUE".into());
    assert_eq!(point.writable(), None);
}

#[test]
fn malformed_native_identity_finer_clock_and_negative_configuration_cannot_be_repaired_to_zero() {
    for change in ["id", "clock", "seconds", "name"] {
        let mut point = point();
        match change {
            "id" => point.native_database_id = "05".into(),
            "clock" => point.observed_at = "2020-01-01T12:00:00.0000000001Z".into(),
            "seconds" => point.target_recovery_time_seconds = Some(u32::MAX),
            "name" => point.database.clear(),
            _ => unreachable!(),
        }
        assert!(!point.is_valid(), "{change}");
        assert!(point.key().is_err());
    }
}

#[test]
fn last_checkdb_keeps_raw_local_datetime_and_distinguishes_the_native_no_record_sentinel_from_unknown() {
    let mut point = point();
    for (value, recorded) in [
        (None, None),
        (Some("1900-01-01T00:00:00"), Some(false)),
        (Some("1900-01-01T00:00:00.000"), Some(false)),
        (Some("1900-01-01T00:00:00.0"), Some(false)),
        (Some("2019-12-28T23:10:00.003"), Some(true)),
    ] {
        point.last_good_checkdb_without_offset = value.map(str::to_owned);
        assert!(point.is_valid());
        assert_eq!(point.has_recorded_checkdb(), recorded);
        let restored: DatabasePropertiesObservation =
            serde_json::from_value(serde_json::to_value(&point).unwrap()).unwrap();
        assert_eq!(restored.last_good_checkdb_without_offset.as_deref(), value);
    }
    for value in
        ["2020-01-01T12:00:00Z", "2020-01-01T12:00:00+02:00", "2020-02-30T12:00:00", "2020-01-01T12:00:00.0001"]
    {
        point.last_good_checkdb_without_offset = Some(value.into());
        assert!(!point.is_valid(), "{value}");
    }
}

#[test]
fn containment_keeps_the_native_code_separate_from_description_and_availability() {
    let mut point = point();
    for (native, expected) in [
        (Some(0), Some(DatabasePropertyState::NoContainment)),
        (Some(1), Some(DatabasePropertyState::PartialContainment)),
        (Some(255), None),
        (None, None),
    ] {
        point.containment = DatabasePropertyCode { code: native, description: Some("PARTIAL".into()) };
        assert!(point.is_valid());
        assert_eq!(point.state(DatabasePropertyCodeKind::Containment), expected);
        let restored: DatabasePropertiesObservation =
            serde_json::from_slice(&serde_json::to_vec(&point).unwrap()).unwrap();
        assert_eq!(restored.containment, point.containment);
    }
    point.containment = DatabasePropertyCode { code: None, description: None };
    assert!(point.is_valid());
    let mut missing = serde_json::to_value(&point).unwrap();
    missing.as_object_mut().unwrap().remove("containment");
    assert!(serde_json::from_value::<DatabasePropertiesObservation>(missing).is_err());
}

#[test]
fn current_and_catalog_ids_and_created_or_renamed_time_are_independent_native_fields_without_incarnation_proof() {
    let mut point = point();
    point.catalog_database_id = "42".into();
    point.catalog_created_without_offset = Some("2019-12-01T08:30:00.003".into());
    assert!(point.is_valid());
    assert_eq!(point.native_database_id, "5");
    for value in ["", "0", "042", "-1"] {
        let mut changed = point.clone();
        changed.catalog_database_id = value.into();
        assert!(!changed.is_valid(), "{value}");
    }
    for value in ["2019-12-01T08:30:00Z", "2019-12-01T08:30:00+02:00", "2019-02-30T08:30:00"] {
        let mut changed = point.clone();
        changed.catalog_created_without_offset = Some(value.into());
        assert!(!changed.is_valid(), "{value}");
    }
    let mut value = serde_json::to_value(&point).unwrap();
    for field in ["catalog_database_id", "catalog_created_without_offset", "local_replica_role"] {
        let saved = value.as_object_mut().unwrap().remove(field).unwrap();
        assert!(serde_json::from_value::<DatabasePropertiesObservation>(value.clone()).is_err(), "{field}");
        value.as_object_mut().unwrap().insert(field.into(), saved);
    }
}

#[test]
fn not_in_group_retains_its_original_verdict_independently_of_later_catalog_state_and_updateability() {
    let mut point = point();
    point.local_replica_role =
        Some(MssqlDatabaseReplicaRole::NotInAvailabilityGroup { observed_at: "2020-01-01T12:00:00Z".into() });
    point.updateability = Some("READ_ONLY".into());
    assert!(point.is_valid());
    point.catalog_database_id = "42".into();
    assert!(!point.is_valid(), "boxed/MI membership does not mix catalog and DMV namespaces");
    point.catalog_database_id = point.native_database_id.clone();
    point.catalog_state.code = None;
    assert!(point.is_valid(), "the earlier native role verdict does not borrow the later catalog state");
    assert!(matches!(point.local_replica_role, Some(MssqlDatabaseReplicaRole::NotInAvailabilityGroup { .. })));
    point.local_replica_role = Some(MssqlDatabaseReplicaRole::Unavailable {
        observed_at: "2020-01-01T12:00:00Z".into(),
        reason: MssqlDatabaseReplicaRoleUnavailable::PermissionDenied,
        native_error_number: Some(229),
    });
    assert!(point.is_valid(), "optional role denial preserves independently available catalog fields");
}
