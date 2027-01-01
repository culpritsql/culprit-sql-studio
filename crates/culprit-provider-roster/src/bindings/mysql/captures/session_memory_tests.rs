use culprit_core::{SnapshotOptIn, telemetry::TelemetryRecord};
use culprit_model::{NativeActivityIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_mysql_knowledge::{
    reads::ReadRow,
    session_memory::{SessionMemoryContext, SessionMemoryObservation, SessionMemorySnapshot},
};

const SOURCE: &str = culprit_mysql_knowledge::reads::sources::SESSION_MEMORY.name;
const INSTANCE_UUID: &str = "b4571c74-3001-4000-8000-000000000001";

fn observation() -> SessionMemoryObservation {
    SessionMemoryObservation {
        source: SOURCE.into(),
        identity: NativeIdentity::new("120")
            .qualified("server_uuid", INSTANCE_UUID)
            .qualified("server_started_second", "1770000000"),
        observed_at: "2026-11-13T10:00:00.500000Z".into(),
        session: NativeActivityIdentity { id: "75".into(), generation: "120".into() },
        tracking_enabled: true,
        current_bytes: Some(u64::MAX.to_string()),
        controlled_current_bytes: Some("0".into()),
        high_water_bytes: Some(u64::MAX.to_string()),
        controlled_high_water_bytes: None,
        current_context: Some(SessionMemoryContext {
            request: NativeActivityIdentity { id: "5".into(), generation: "999".into() },
            observed_at: "2026-11-13T10:00:00.600000Z".into(),
            database: Some("app".into()),
            query_hash: Some("0123456789abcdef0123456789abcdef".into()),
        }),
        native_properties: [("INSTRUMENTED".into(), "YES".into())].into(),
    }
}

fn snapshot() -> SessionMemorySnapshot {
    SessionMemorySnapshot {
        source: SOURCE.into(),
        observed_from: "2026-11-13T10:00:00.100000Z".into(),
        observed_until: "2026-11-13T10:00:00.900000Z".into(),
        resource: SharedResourceIdentity {
            engine: culprit_portable_roster::engine_ids::MYSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("mysql-server").qualified("server_uuid", INSTANCE_UUID),
            native: NativeIdentity::new(INSTANCE_UUID),
        },
        observations: vec![observation()],
    }
}

#[test]
fn a_declared_session_memory_server_must_match_the_observed_instance() {
    let mut batch = snapshot();
    let row = &mut batch.observations[0];
    row.identity.qualifiers.insert("server_uuid".into(), "c161d78b-0000-4000-8000-000000000002".into());
    assert!(row.is_valid());
    assert!(!batch.is_valid());

    // A provider can omit this native qualifier. It cannot contradict its original owner.
    batch.observations[0].identity.qualifiers.remove("server_uuid");
    assert!(batch.is_valid());

    batch.resource.native.id = "c161d78b-0000-4000-8000-000000000002".into();
    assert!(!batch.is_valid(), "the original namespace still names another server");
}

#[test]
fn exporting_and_reopening_a_session_allocation_require_its_native_owner_dataset_and_both_clocks() {
    use super::bind_mysql_frozen;
    use culprit_core::telemetry::{
        CollectionDescription, CollectionRequest, CollectionSelection, ExportedRecord, SnapshotDataset,
        SourceObservation,
    };
    use culprit_model::{CaptureIdentity, StateSourceCoverage};
    use culprit_mysql_knowledge::{
        frozen_capture::{FrozenCapture, InstanceCapture},
        reads::{FrozenRows, InstanceRead, RowsFrame},
    };
    use culprit_protocol::CollectionSubject;

    let batch = snapshot();
    let request = CollectionRequest {
        subject: CollectionSubject::Shared { resource: batch.resource.clone() },
        selection: CollectionSelection::plain_snapshot(InstanceRead::SessionMemory.dataset()),
        budget: Default::default(),
    };
    let capture = FrozenCapture::Rows(Box::new(FrozenRows::SessionMemory(RowsFrame {
        owner: InstanceCapture {
            member: batch.resource,
            process_epoch: "observed-process".into(),
            observed_from: batch.observed_from,
            observed_until: batch.observed_until,
        },
        coverage: StateSourceCoverage::observed(SOURCE.into(), 1, true),
        rows: batch.observations,
    })));
    let mut frame = bind_mysql_frozen(capture, &request).unwrap();
    let row = frame.records.pop().unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let capture = CaptureIdentity { observation_id: "allocation".into(), revision: None };
    let bind = |source: &CollectionDescription| {
        ExportedRecord::new_in(source, &capture, row.clone(), roster.require(&source.target.engine()).unwrap())
    };
    let sent = bind(&frame.description).unwrap();
    sent.record.validate_retained_native_row(&frame.description).unwrap();
    for change in ["instance", "dataset", "allocation", "context", "undeclared-source"] {
        let mut source = frame.description.clone();
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
        match change {
            "instance" => {
                source.target = culprit_protocol::CollectionTarget::Shared(
                    culprit_mysql_knowledge::instance::resource(
                        culprit_mysql_knowledge::reads::Flavor::Mysql,
                        "c161d78b-0000-4000-8000-000000000002",
                    )
                    .unwrap(),
                );
            }
            "dataset" => snapshot.dataset = SnapshotDataset::Operational,
            "undeclared-source" => snapshot.sources[0].source = "different-source".into(),
            "allocation" => snapshot.observed_from = "2026-11-13T10:00:00.550000Z".into(),
            "context" => snapshot.observed_until = "2026-11-13T10:00:00.550000Z".into(),
            _ => unreachable!(),
        }
        assert!(snapshot.is_valid());
        assert!(bind(&source).is_err(), "export {change}");
        assert!(sent.record.validate_retained_native_row(&source).is_err(), "reopened {change}");
    }
}

#[test]
fn exact_native_allocations_zero_and_unknown_survive_the_operational_wire_contract() {
    let value = observation();
    let obs = culprit_core::Observation::engine_sample(
        SOURCE,
        value.key().unwrap(),
        culprit_core::facts::EngineFact::Mysql(culprit_mysql_knowledge::facts::MysqlFact::SessionMemory(Box::new(
            value.clone(),
        ))),
    );
    assert_eq!(obs.scope, culprit_model::MeasurementScope::Server);
    let record = TelemetryRecord::Operational(obs);
    assert!(record.is_valid());
    let encoded = serde_json::to_string(&record).unwrap();
    let decoded: TelemetryRecord = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, record);
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
        culprit_mysql_knowledge::facts::MysqlFact::SessionMemory(roundtrip),
    )) = record_fact(&decoded)
    else {
        panic!("session memory fact")
    };
    assert_eq!(roundtrip.current_bytes.as_deref(), Some("18446744073709551615"));
    assert_eq!(roundtrip.controlled_current_bytes.as_deref(), Some("0"));
    assert!(roundtrip.controlled_high_water_bytes.is_none());
    assert_eq!(roundtrip.session, value.session);
    assert!(decoded.definition_payloads().next().is_none(), "a native digest is context, never SQL text");
}

fn record_fact(record: &TelemetryRecord) -> &culprit_core::ObservationBody {
    let TelemetryRecord::Operational(observation) = record else { panic!("operational observation") };
    &observation.body
}

#[test]
fn disabled_tracking_preserves_unknown_values_and_rejects_a_fabricated_measured_zero() {
    let mut value = observation();
    value.tracking_enabled = false;
    value.current_bytes = None;
    value.controlled_current_bytes = None;
    value.high_water_bytes = None;
    value.controlled_high_water_bytes = None;
    assert!(value.is_valid());
    let mut current = value.clone();
    current.current_bytes = Some("0".into());
    let mut controlled = value.clone();
    controlled.controlled_current_bytes = Some("0".into());
    let mut high_water = value.clone();
    high_water.high_water_bytes = Some("0".into());
    let mut controlled_high_water = value;
    controlled_high_water.controlled_high_water_bytes = Some("0".into());
    assert!([current, controlled, high_water, controlled_high_water].iter().all(|value| !value.is_valid()));
}

#[test]
fn allocation_values_are_unsigned_native_integers_without_overflow_or_float_substitution() {
    for invalid in ["-1", "18446744073709551616", "NaN", "1.5", "1e6", ""] {
        let mut value = observation();
        value.current_bytes = Some(invalid.into());
        assert!(!value.is_valid(), "{invalid}");
    }
}

#[test]
fn native_session_lifetime_identity_is_independent_of_counters_and_current_statement_context() {
    let mut value = observation();
    let original = value.key().unwrap();
    value.current_bytes = Some("128".into());
    value.high_water_bytes = Some("512".into());
    value.observed_at = "2026-11-13T10:00:00.700000Z".into();
    value.current_context.as_mut().unwrap().request.generation = "another-request".into();
    assert!(value.is_valid());
    assert_eq!(value.key().unwrap(), original);
    value.identity = NativeIdentity::new("121")
        .qualified("server_uuid", INSTANCE_UUID)
        .qualified("server_started_second", "1770000000");
    value.session.generation = "121".into();
    assert_ne!(value.key().unwrap(), original);
}

#[test]
fn independently_observed_context_and_allocations_must_each_fit_the_authenticated_capture_bounds() {
    let value = snapshot();
    assert!(value.is_valid());
    assert_ne!(value.observations[0].observed_at, value.observations[0].current_context.as_ref().unwrap().observed_at);
    for clock in [
        "2026-11-13T10:00:00.099999Z",
        "2026-11-13T10:00:00.900001Z",
        "2026-11-13T10:00:00.500000+01:00",
        "2026-11-13T10:00:00",
        "not-a-native-clock",
    ] {
        let mut outside = value.clone();
        outside.observations[0].observed_at = clock.into();
        assert!(!outside.is_valid(), "allocation clock: {clock}");
        let mut outside = value.clone();
        outside.observations[0].current_context.as_mut().unwrap().observed_at = clock.into();
        assert!(!outside.is_valid(), "context clock: {clock}");
    }
    let mut independently_ordered = value;
    independently_ordered.observations[0].current_context.as_mut().unwrap().observed_at =
        "2026-11-13T10:00:00.400000Z".into();
    assert!(independently_ordered.is_valid(), "the common contract does not invent atomicity or observation order");
}

#[test]
fn a_session_capture_rejects_pool_ownership_source_mismatch_and_duplicate_native_entities() {
    let mut value = snapshot();
    value.resource.kind = SharedResourceKind::Pool;
    assert!(!value.is_valid());
    let mut value = snapshot();
    value.observations[0].source = "another native source".into();
    assert!(!value.is_valid());
    let mut value = snapshot();
    let mut changed_counters = value.observations[0].clone();
    changed_counters.current_bytes = Some("1".into());
    value.observations.push(changed_counters);
    assert!(!value.is_valid(), "one mutable session cannot acquire two identities from different counter values");
    let mut value = snapshot();
    value.observed_until = "2026-11-13T10:00:00Z".into();
    assert!(!value.is_valid());
}

#[test]
fn an_operational_wrapper_cannot_substitute_another_source_for_the_native_session_fact() {
    let value = observation();
    let row = culprit_core::Observation::engine_sample(
        "different source",
        value.key().unwrap(),
        culprit_core::facts::EngineFact::Mysql(culprit_mysql_knowledge::facts::MysqlFact::SessionMemory(Box::new(
            value,
        ))),
    );
    assert!(!row.is_valid());
}

#[test]
fn a_read_of_session_memory_answers_its_own_option_and_no_other() {
    let mut scan: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/mysql-demo.json")).unwrap();
    let session_memory = SnapshotOptIn::Own(culprit_model::SourceId::from_static(
        culprit_mysql_knowledge::reads::sources::SESSION_MEMORY.name,
    ));
    let answered = |scan: &culprit_core::SnapshotDraft| -> Vec<_> {
        SnapshotOptIn::declared().into_iter().filter(|option| option.has_evidence(scan)).collect()
    };
    culprit_mysql_knowledge::facts::scan::set_session_memory(&mut scan, None).unwrap();
    let before = answered(&scan);
    assert!(!before.contains(&session_memory));
    culprit_mysql_knowledge::facts::scan::set_session_memory(&mut scan, Some(snapshot())).unwrap();
    let mut after = answered(&scan);
    after.retain(|option| !before.contains(option));
    assert_eq!(after, std::slice::from_ref(&session_memory));
    // A row that claims another source is no answer.
    scan.observations.last_mut().unwrap().source = "elsewhere".into();
    assert!(!session_memory.has_evidence(&scan));
}

#[test]
fn a_shared_session_allocation_names_the_same_server_in_its_resource_and_its_rows() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut original: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/mysql-demo.json")).unwrap();
    let evidence = snapshot();
    culprit_mysql_knowledge::facts::scan::set_session_memory(&mut original, Some(evidence.clone())).unwrap();
    let shared =
        culprit_core::redact::redact_snapshot_in(&culprit_core::ResolvedSnapshot::resolve(&original, &roster).unwrap())
            .unwrap();
    let shared_evidence = culprit_mysql_knowledge::facts::scan::session_memory(&shared).unwrap();
    assert!(shared_evidence.is_valid());
    assert_eq!(
        shared_evidence.observations[0].identity.qualifiers.get("server_uuid"),
        shared_evidence.resource.namespace.qualifiers.get("server_uuid"),
        "the same physical identity must keep its equality relationships"
    );
    assert_eq!(shared_evidence.observations[0].current_bytes, evidence.observations[0].current_bytes);
    assert_eq!(shared_evidence.resource.native.id, INSTANCE_UUID);
    let qualifiers = &shared_evidence.observations[0].identity.qualifiers;
    assert_eq!(qualifiers["server_uuid"], INSTANCE_UUID);
    assert_eq!(qualifiers["server_started_second"], "1770000000");
    assert_eq!(shared_evidence.observations[0].current_context, evidence.observations[0].current_context);
    assert_eq!(culprit_mysql_knowledge::facts::scan::session_memory(&original).unwrap(), &evidence);
    assert_eq!(
        serde_json::to_value(&shared).unwrap(),
        serde_json::to_value(
            culprit_core::redact::redact_snapshot_in(
                &culprit_core::ResolvedSnapshot::resolve(&shared, &roster).unwrap()
            )
            .unwrap()
        )
        .unwrap()
    );
}

#[test]
fn sharing_cannot_make_a_foreign_session_allocation_match_its_instance() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut original: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/mysql-demo.json")).unwrap();
    let mut evidence = snapshot();
    let foreign = "c161d78b-0000-4000-8000-000000000002";
    evidence.observations[0].identity.qualifiers.insert("server_uuid".into(), foreign.into());
    assert!(!evidence.is_valid());
    culprit_mysql_knowledge::facts::scan::set_session_memory(&mut original, Some(evidence)).unwrap();
    let shared =
        culprit_core::redact::redact_snapshot_in(&culprit_core::ResolvedSnapshot::resolve(&original, &roster).unwrap())
            .unwrap();
    assert!(culprit_mysql_knowledge::facts::scan::session_memory(&shared).is_none());
    assert_eq!(shared.source_outcome(SOURCE).unwrap().state, culprit_model::SourceState::Unavailable);
    let wire = serde_json::to_string(&shared).unwrap();
    assert!(!wire.contains(foreign) && !wire.contains(INSTANCE_UUID));
}

#[test]
fn mysql_session_memory_refuses_another_engines_instance() {
    let mut batch = snapshot();
    assert!(batch.is_valid());
    batch.resource.engine = culprit_portable_roster::engine_ids::POSTGRES;
    assert!(!batch.is_valid());
}

#[test]
fn shared_session_memory_names_its_source_and_database_and_drops_open_properties() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut original: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/mysql-demo.json")).unwrap();
    let mut read = snapshot();
    read.source = "private-session-collector".into();
    let row = &mut read.observations[0];
    row.source.clone_from(&read.source);
    row.current_context.as_mut().unwrap().database = Some("private-session-database".into());
    row.native_properties.insert("private-session-extension".into(), "private-session-value".into());
    row.native_properties.insert("thread_instrumentation".into(), "private-session-state".into());
    assert!(read.is_valid());
    culprit_mysql_knowledge::facts::scan::set_session_memory(&mut original, Some(read.clone())).unwrap();
    let shared =
        culprit_core::redact::redact_snapshot_in(&culprit_core::ResolvedSnapshot::resolve(&original, &roster).unwrap())
            .unwrap();
    let retained = culprit_mysql_knowledge::facts::scan::session_memory(&shared).unwrap();
    assert!(retained.is_valid());
    let sample = &retained.observations[0];
    assert_eq!(sample.current_context, read.observations[0].current_context);
    assert_eq!(retained.source, read.source);
    assert_eq!(sample.source, retained.source);
    assert_eq!(sample.current_bytes, read.observations[0].current_bytes);
    assert_eq!(sample.native_properties, std::collections::BTreeMap::from([("INSTRUMENTED".into(), "YES".into())]));
    assert_eq!(culprit_mysql_knowledge::facts::scan::session_memory(&original), Some(&read));
}
