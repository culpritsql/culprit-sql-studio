use super::{ExecutionGrantObservation, NativeReadContext, RequestMemorySnapshot};
use crate::telemetry::TelemetryRecord;
use culprit_model::MeasurementScope;
use culprit_model::SharedResourceKind;
use culprit_model::identity::DatabaseIdentity;
use culprit_model::plan::{ActivityClient, DefinitionPayload, REDACTION_VERSION};
use culprit_model::{ActivityScopeBasis, NativeIdentity, SharedResourceIdentity};
use culprit_mssql::request_work::memory::{
    ExecutionGrantQueue, ExecutionGrantResourceObservation, ExecutionGrantState, RequestGrantAssociation,
};
use culprit_mssql_portable::reports::admission::GrantStatementRelationship;
use culprit_protocol::{CollectionTarget, SourcePartition};

pub(super) fn context(at: &str) -> NativeReadContext {
    NativeReadContext {
        target: DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "sample",
            "fixture.invalid",
            1433,
            None,
        )
        .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                kind: SharedResourceKind::Node,
                namespace: NativeIdentity::new("fixture-logical-database"),
                native: NativeIdentity::new("fixture-native-member"),
            }),
            epoch: Some("fixture-native-process-epoch".into()),
        },
        observed_from: at.into(),
        observed_until: at.into(),
        database_writable: Some(true),
    }
}

pub(crate) fn grant() -> ExecutionGrantObservation {
    ExecutionGrantObservation {
        source: crate::source_id::CURRENT_REQUEST_MEMORY.into(),
        identity: NativeIdentity::new("42:0").qualified("requested_without_offset", "2020-01-01T10:00:00.003"),
        observed_at: "2020-01-01T08:01:00Z".into(),
        state: ExecutionGrantState::Granted,
        request_association: RequestGrantAssociation::GenerationChecked,
        statement_relationship: GrantStatementRelationship::ObservedCurrentStatement,
        request: Some(super::super::super::activity::tests::request("42")),
        scope: Some(MeasurementScope::Database),
        requested_without_offset: "2020-01-01T10:00:00.003".into(),
        granted_without_offset: Some("2020-01-01T10:00:00.006".into()),
        requested_kibibytes: Some("9007199254740993".into()),
        required_kibibytes: Some("64".into()),
        granted_kibibytes: Some("1024".into()),
        used_kibibytes: Some("0".into()),
        maximum_used_kibibytes: Some("16".into()),
        ideal_kibibytes: None,
        wait_ms: None,
        timeout_seconds: Some("25".into()),
        degree_of_parallelism: Some("1".into()),
        reserved_workers: None,
        used_workers: None,
        maximum_used_workers: None,
        resource: Some(NativeIdentity::new("2").qualified("resource_semaphore_id", "0")),
        resource_observation: None,
        workload_group: None,
        workload_group_tempdb: None,
        queue: ExecutionGrantQueue::default(),
        native_properties: Default::default(),
        available_columns: vec!["requested_memory_kb".into(), "ideal_memory_kb".into()],
        native_null_columns: vec!["ideal_memory_kb".into()],
    }
}

#[test]
fn current_grants_preserve_exact_native_values_and_keep_lifetime_identity_independent_of_mutable_counters() {
    let mut value = grant();
    assert!(value.is_valid());
    let key = value.key().unwrap();
    assert_eq!(value.requested_kibibytes.as_deref(), Some("9007199254740993"));
    assert_eq!(value.used_kibibytes.as_deref(), Some("0"));
    assert_eq!(value.ideal_kibibytes, None);
    value.used_kibibytes = Some("512".into());
    value.maximum_used_kibibytes = Some("1024".into());
    value.granted_without_offset = None;
    value.granted_kibibytes = None;
    value.state = ExecutionGrantState::Waiting;
    assert!(value.is_valid());
    assert_eq!(value.key().unwrap(), key);
    value.identity = value.identity.qualified("requested_without_offset", "2020-01-01T10:01:00.003");
    assert_ne!(value.key().unwrap(), key);
}

#[test]
fn unknown_request_and_masked_resources_never_become_healthy_zero_or_an_invented_owner() {
    let mut value = grant();
    value.request = None;
    value.scope = None;
    value.request_association = RequestGrantAssociation::ChangedRequest;
    value.statement_relationship = GrantStatementRelationship::Unresolved;
    value.resource = None;
    assert!(value.is_valid());
    value.scope = Some(MeasurementScope::Database);
    assert!(!value.is_valid());
    value.scope = None;
    value.statement_relationship = GrantStatementRelationship::ObservedCurrentStatement;
    assert!(!value.is_valid());
}

#[test]
fn grant_context_validation_rejects_invalid_scope_counts_time_and_column_presence() {
    for invalid in ["-1", "NaN", "18446744073709551616"] {
        let mut value = grant();
        value.used_kibibytes = Some(invalid.into());
        assert!(!value.is_valid());
    }
    let mut value = grant();
    value.native_null_columns.push("unreported_column".into());
    assert!(!value.is_valid());
    let mut value = grant();
    value.granted_without_offset = Some("not a native timestamp".into());
    assert!(!value.is_valid());
    let mut value = grant();
    value.request.as_mut().unwrap().scope = ActivityScopeBasis::OtherDatabase;
    assert!(!value.is_valid());
    let mut value = grant();
    value.request.as_mut().unwrap().key.request = None;
    assert!(!value.is_valid());
}

#[test]
fn request_memory_capture_keeps_empty_source_identity_and_rejects_mixed_or_duplicate_rows() {
    let row = grant();
    let mut captured = RequestMemorySnapshot {
        context: context(&row.observed_at),
        source: row.source.clone(),
        observed_at: row.observed_at.clone(),
        observations: Vec::new(),
    };
    assert!(captured.is_valid());
    captured.observations.push(row.clone());
    assert!(captured.is_valid());
    captured.observations.push(row);
    assert!(!captured.is_valid());
    captured.observations.pop();
    captured.observations[0].source = "another-native-source".into();
    assert!(!captured.is_valid());
    captured.observations[0].source = captured.source.clone();
    captured.observations[0].observed_at = "2020-01-01T08:01:00.001Z".into();
    assert!(!captured.is_valid(), "a point capture cannot move a row to another sample clock");
    captured.observations.clear();
    captured.observed_at = "2020-01-01T08:01:00".into();
    assert!(!captured.is_valid(), "an empty capture still requires an established UTC clock");
}

#[test]
fn request_memory_capture_binds_associated_database_context_without_assigning_unresolved_rows() {
    let row = grant();
    let mut captured = RequestMemorySnapshot {
        context: context(&row.observed_at),
        source: row.source.clone(),
        observed_at: row.observed_at.clone(),
        observations: vec![row],
    };
    assert!(captured.is_valid());
    captured.context.target = DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "other-database",
        "fixture.invalid",
        1433,
        None,
    )
    .into();
    assert!(captured.context.is_valid());
    assert!(!captured.is_valid(), "a valid native read cannot relabel a request from another database");

    let unresolved = &mut captured.observations[0];
    unresolved.request = None;
    unresolved.scope = None;
    unresolved.request_association = RequestGrantAssociation::MissingRequest;
    unresolved.statement_relationship = GrantStatementRelationship::Unresolved;
    assert!(captured.is_valid(), "an unresolved reservation remains a native positive, without database ownership");
    assert_eq!(captured.observations[0].requested_kibibytes.as_deref(), Some("9007199254740993"));

    let SourcePartition::InstanceLocal { member: Some(member), .. } = &captured.context.partition else { panic!() };
    captured.context.target = CollectionTarget::Shared(member.clone());
    assert!(captured.context.is_valid());
    assert!(!captured.is_valid(), "a database request-memory capture cannot become a shared-resource capture");
}

#[test]
fn resource_ids_remain_native_and_export_payloads_and_redaction_use_the_existing_activity_contract() {
    let mut value = grant();
    let raw = "SELECT * FROM t WHERE id=42";
    value.request.as_mut().unwrap().statement = DefinitionPayload::Available {
        text: raw.into(),
        sha256: culprit_model::Digest::sha256(raw.as_bytes()),
        redaction_version: REDACTION_VERSION,
        recompile_on_execution: None,
    };
    value.request.as_mut().unwrap().client = Some(ActivityClient {
        application: Some("application-name".into()),
        user: Some("private-user".into()),
        host: None,
    });
    let record = TelemetryRecord::Operational(crate::Observation::engine_sample(
        value.source.clone(),
        value.key().unwrap(),
        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::ExecutionGrant(Box::new(value.clone()))),
    ));
    assert!(record.is_valid());
    let fields = record.definition_payloads().collect::<Vec<_>>();
    assert_eq!(fields.len(), 1);
    let json = serde_json::json!({"record": &record});
    assert_eq!(json.pointer(fields[0].pointer.as_ref()).unwrap(), &serde_json::to_value(fields[0].payload).unwrap());
    let redaction_roster =
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    value.redact_for_grammar(redaction_roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar());
    assert_eq!(
        value.request.as_ref().unwrap().client.as_ref().unwrap().application.as_deref(),
        Some("application-name")
    );
    assert!(
        matches!(&value.request.as_ref().unwrap().statement,DefinitionPayload::Available{text,..} if !text.contains("42"))
    );
    assert_eq!(value.resource.as_ref().unwrap().qualifiers["resource_semaphore_id"], "0");
}

#[test]
fn detached_request_sharing_cannot_borrow_a_database_from_a_collapsed_label() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    let mut value = grant();
    value.source = "private-grant-source-canary".into();
    let read = RequestMemorySnapshot {
        context: context(&value.observed_at),
        source: value.source.clone(),
        observed_at: value.observed_at.clone(),
        observations: vec![value],
    };
    assert!(read.is_valid());
    assert!(!read.is_valid_for_database(&snapshot.server.database));
    snapshot.pressure.get_or_insert_default().native.request_memory = Some(read);
    let share = |input: &crate::SnapshotDraft| {
        crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, input)).unwrap()
    };
    let shared = share(&snapshot);
    assert!(shared.pressure.as_ref().unwrap().native.request_memory.is_none());
    assert!(!serde_json::to_string(&shared).unwrap().contains("-canary"));
    let gap = shared.sources.iter().find(|source| source.source == crate::source_id::CURRENT_REQUEST_MEMORY).unwrap();
    assert_eq!(gap.state, culprit_model::coverage::SourceState::Unavailable);
    assert_eq!(gap.reason_text(), Some(culprit_model::t!("view.request_memory.invalid_capture").as_str()));
    assert_eq!(serde_json::to_value(&shared).unwrap(), serde_json::to_value(share(&shared)).unwrap());

    let request = &mut snapshot.pressure.as_mut().unwrap().native.request_memory.as_mut().unwrap().observations[0];
    request.request.as_mut().unwrap().database = Some(snapshot.server.database.clone());
    let read = snapshot.pressure.as_ref().unwrap().native.request_memory.as_ref().unwrap();
    assert!(!read.is_valid(), "the request is now foreign to its original read context");
    assert!(share(&snapshot).pressure.as_ref().unwrap().native.request_memory.is_none());
}

#[test]
fn sharing_request_memory_removes_client_identity_and_literals_without_changing_the_collected_evidence() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    let mut value = grant();
    value.resource_observation = Some(resource_observation());
    value.source = "private-grant-source-canary".into();
    snapshot.server.database = "sample".into();
    snapshot.identity.as_mut().unwrap().database.clone_from(&snapshot.server.database);
    let raw = "SELECT * FROM t WHERE name=N'private-query-canary'";
    let request = value.request.as_mut().unwrap();
    request.statement = DefinitionPayload::Available {
        text: raw.into(),
        sha256: culprit_model::Digest::sha256(raw.as_bytes()),
        redaction_version: REDACTION_VERSION,
        recompile_on_execution: None,
    };
    request.client = Some(ActivityClient {
        application: Some("private-application-canary".into()),
        user: Some("private-user-canary".into()),
        host: Some("private-host-canary".into()),
    });
    snapshot.pressure.get_or_insert_default().native.request_memory = Some(RequestMemorySnapshot {
        context: context(&value.observed_at),
        source: value.source.clone(),
        observed_at: value.observed_at.clone(),
        observations: vec![value.clone()],
    });

    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    let serialized = serde_json::to_string(&shared).unwrap();
    assert!(!serialized.contains("-canary"));
    let grants = shared.pressure.as_ref().unwrap().native.request_memory.as_ref().unwrap();
    assert!(grants.is_valid_for_database(&shared.server.database));
    let shared_grant = &grants.observations[0];
    assert_eq!(shared_grant.source, grants.source);
    assert_ne!(shared_grant.source, value.source);
    assert!(shared_grant.request.as_ref().unwrap().client.is_none());
    assert_eq!(shared_grant.identity, value.identity);
    assert_eq!(shared_grant.scope, value.scope);
    assert_eq!(shared_grant.requested_kibibytes, value.requested_kibibytes);
    assert_eq!(shared_grant.resource_observation, value.resource_observation);
    assert_eq!(snapshot.pressure.as_ref().unwrap().native.request_memory.as_ref().unwrap().observations[0], value);
    assert_eq!(
        serde_json::to_value(&shared).unwrap(),
        serde_json::to_value(
            crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
        )
        .unwrap()
    );
}

fn resource_observation() -> ExecutionGrantResourceObservation {
    ExecutionGrantResourceObservation {
        available_kibibytes: Some("-64".into()),
        granted_kibibytes: Some("9007199254740993".into()),
        grantee_count: Some("0".into()),
        waiter_count: None,
    }
}

#[test]
fn shared_resource_counters_preserve_signed_availability_exact_integers_zero_and_native_null() {
    let observed = resource_observation();
    assert!(observed.is_valid());
    let restored: ExecutionGrantResourceObservation =
        serde_json::from_value(serde_json::to_value(&observed).unwrap()).unwrap();
    assert_eq!(restored, observed);
    for value in [i64::MIN.to_string(), "0".into(), i64::MAX.to_string()] {
        let mut observed = observed.clone();
        observed.available_kibibytes = Some(value);
        assert!(observed.is_valid());
    }
    for value in ["9223372036854775808", "-9223372036854775809", "NaN", "1.5", "+1", "-0"] {
        let mut observed = observed.clone();
        observed.available_kibibytes = Some(value.into());
        assert!(!observed.is_valid(), "{value}");
    }
    for field in ["granted", "grantees", "waiters"] {
        let mut observed = observed.clone();
        match field {
            "granted" => observed.granted_kibibytes = Some("-1".into()),
            "grantees" => observed.grantee_count = Some("-1".into()),
            _ => observed.waiter_count = Some("-1".into()),
        }
        assert!(!observed.is_valid(), "{field}");
    }
}

#[test]
fn nullable_resource_acquisition_is_required_and_never_defaults_missing_evidence_to_null() {
    let row = grant();
    let encoded = serde_json::to_value(&row).unwrap();
    assert_eq!(encoded["resource_observation"], serde_json::Value::Null);
    assert_eq!(serde_json::from_value::<ExecutionGrantObservation>(encoded.clone()).unwrap(), row);
    let mut missing = encoded;
    missing.as_object_mut().unwrap().remove("resource_observation");
    assert!(serde_json::from_value::<ExecutionGrantObservation>(missing).is_err());
    for field in ["available_kibibytes", "granted_kibibytes", "grantee_count", "waiter_count"] {
        let mut missing = serde_json::to_value(resource_observation()).unwrap();
        missing.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<ExecutionGrantResourceObservation>(missing).is_err(), "{field}");
    }
}

#[test]
fn shared_resource_counters_require_the_enclosing_native_resource_but_never_change_the_grant_identity() {
    let mut row = grant();
    let original_key = row.key().unwrap();
    row.resource_observation = Some(resource_observation());
    assert!(row.is_valid());
    assert_eq!(row.key().unwrap(), original_key);
    row.resource_observation.as_mut().unwrap().available_kibibytes = Some("0".into());
    assert_eq!(row.key().unwrap(), original_key);
    row.resource = None;
    assert!(!row.is_valid());
    row.resource_observation = None;
    assert!(row.is_valid(), "unavailable resource acquisition retains the original grant");
}

#[test]
fn an_output_grant_without_group_counters_still_requires_the_live_owner_and_point_clock() {
    let point = grant();
    assert!(point.workload_group_tempdb.is_none());
    let owner = context(&point.observed_at);
    assert!(point.fits_output_read(&owner, &owner.target));
    let mut stale = owner.clone();
    stale.observed_from = "2020-01-01T08:02:00Z".into();
    stale.observed_until = stale.observed_from.clone();
    assert!(stale.is_valid());
    assert!(!point.fits_output_read(&stale, &owner.target));
    let mut unknown = owner.clone();
    unknown.database_writable = None;
    assert!(!point.fits_output_read(&unknown, &owner.target));
    let mut other = owner.target.clone();
    let CollectionTarget::Database(database) = &mut other else { panic!() };
    database.database = "another-database".into();
    assert!(!point.fits_output_read(&owner, &other));
}
