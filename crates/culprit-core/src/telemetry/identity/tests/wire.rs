//! The wire contract uses ordered tuples, canonical UTC instants and compact JSON.
use super::{CaptureIdentity, ExportedRecord, TelemetryRecord, export_runtime, source, wait};
use culprit_protocol::{EXPORT_FORMAT_VERSION, NativeRecordIdentity, REPRESENTATION_VERSION, capture_digest};

fn expected_json(value: &impl serde::Serialize) -> String {
    serde_json::to_string(value).unwrap()
}

fn assert_export(export: &ExportedRecord, native: NativeRecordIdentity, record_id: Option<String>) {
    let batch = capture_digest(&("capture-batch-v1", &export.capture.observation_id, native.stream())).unwrap();
    let expected = format!(
        r#"{{"format_version":{},"representation_version":{},"capture":{},"batch_id":{},"record_id":{},"record":{}}}"#,
        EXPORT_FORMAT_VERSION,
        REPRESENTATION_VERSION,
        expected_json(&export.capture),
        expected_json(&batch),
        expected_json(&record_id),
        expected_json(&export.record),
    );
    assert_eq!(export.record.stream(), native.stream());
    assert_eq!(serde_json::to_vec(&export.record.native_identity()).unwrap(), expected_json(&native).as_bytes());
    assert_eq!(serde_json::to_vec(export).unwrap(), expected.as_bytes());
}

#[test]
fn the_history_wire_keeps_canonical_intervals_category_and_unresolved_references() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = source();
    let engine = crate::test_support::engine(&roster, &source.target.engine());
    let capture = CaptureIdentity { observation_id: "wait-observation".into(), revision: None };
    let interval = ("7", "2020-01-01T06:00:00.000000000Z", "2020-01-01T07:00:00.000000000Z");
    let id = source.target.telemetry_id().unwrap();
    let expected_scope = capture_digest(&("outbox-source-v1", &id, &source.source, ())).unwrap();
    let expected_range = culprit_protocol::TelemetryRange::NativeInterval {
        interval: culprit_model::time::TelemetryInterval {
            native_id: interval.0.into(),
            from: interval.1.into(),
            until: interval.2.into(),
        },
    };
    let expected = format!(r#"{{"scope_id":"{}","range":{}}}"#, expected_scope, expected_json(&expected_range));
    assert_eq!(serde_json::to_vec(&source.captured_range().unwrap()).unwrap(), expected.as_bytes());

    let runtime = export_runtime(None, None).unwrap();
    let TelemetryRecord::QueryRuntime(row) = &runtime.record else { panic!("runtime") };
    let runtime_id =
        capture_digest(&("runtime-native-row-v2", &id, &source.source, (interval, &row.key.native))).unwrap();
    assert_export(&runtime, NativeRecordIdentity::Runtime(row.key.native.clone()), Some(runtime_id));

    let mut record = wait(&source);
    let TelemetryRecord::QueryWaits(row) = &record else { panic!("wait") };
    let wait_id =
        capture_digest(&("wait-native-row-v2", &id, &source.source, (interval, &row.key.native, &row.category)))
            .unwrap();
    let native = NativeRecordIdentity::Waits { key: row.key.native.clone(), category: row.category.clone() };
    let resolved = ExportedRecord::new_in(&source, &capture, record.clone(), engine).unwrap();
    assert_export(&resolved, native.clone(), Some(wait_id));

    let TelemetryRecord::QueryWaits(row) = &mut record else { panic!("wait") };
    row.key.references.plan.as_mut().unwrap().definition_id = None;
    let unresolved = ExportedRecord::new_in(&source, &capture, record, engine).unwrap();
    assert_export(&unresolved, native, None);
}

#[test]
fn retained_measurements_must_still_belong_to_the_declared_population() {
    use culprit_evidence::original_projection::validate_native_records;

    let roster = culprit_portable_roster::builtin_roster();
    let mut source = source();
    let engine = crate::test_support::engine(&roster, &source.target.engine());
    let capture = CaptureIdentity { observation_id: "wait-observation".into(), revision: None };
    let waits = ExportedRecord::new_in(&source, &capture, wait(&source), engine).unwrap();
    let runtime = export_runtime(None, None).unwrap();
    validate_native_records(&source, [&runtime, &waits]).unwrap();
    let crate::telemetry::SourceObservation::QueryHistory(history) = &mut source.observation else {
        panic!("query history")
    };
    history.dimensions.insert("replica_group_id".into(), vec!["2".into()]);
    assert!(source.partition_is_consistent());
    for record in [&runtime, &waits] {
        assert!(ExportedRecord::new_in(&source, &record.capture, record.record.clone(), engine).is_err());
        assert!(validate_native_records(&source, [record]).is_err());
    }
}
