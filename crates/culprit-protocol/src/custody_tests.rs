use crate::{
    CollectionManifest, DiagnosticEvidenceRef, ExportedRecord, NativeRecordIdentity, SavedInvestigation,
    TelemetryRange, TelemetryStream, batch_id, canonical_time,
};
use culprit_model::{CaptureIdentity, Result};
use serde_json::Value;

#[test]
fn original_export_sha256_uses_the_canonical_record_without_a_line_terminator() {
    let bytes = concat!(
        r#"{"format_version":102,"representation_version":8,"capture":{"observation_id":"fixture","revision":null},"#,
        r#""batch_id":"4d0a88c95ae7faee9e32f5a5bdae8c606d36bff61985fb7701ade1f5395b731b","#,
        r#""record_id":null,"record":{"waiting":null}}"#,
    );
    let export = ExportedRecord::<Value>::decode_current(bytes.as_bytes()).unwrap();
    assert_eq!(export.batch_id, batch_id("fixture", TelemetryStream::QueryWaits).unwrap());
    assert_eq!(serde_json::to_string(&export).unwrap(), bytes);
    assert_eq!(export.payload_sha256().unwrap(), "fd074d87ef8d7020f8f6b0d8dc1f3853f37a2800b6cf94e009d8fce616c7d139");
}

#[test]
fn unsupported_original_versions_are_refused_before_the_native_record() {
    use culprit_model::{ErrorDetail, error_detail::DeliveryProblem};
    for (bytes, problem) in [
        (r#"{"format_version":101,"representation_version":8}"#, DeliveryProblem::UnsupportedSchema),
        (r#"{"format_version":102,"representation_version":7,"record":false}"#, DeliveryProblem::UnsupportedSchema),
        (r#"{"format_version":102,"representation_version":8,"record":false}"#, DeliveryProblem::Integrity),
    ] {
        let error = ExportedRecord::<String>::decode_current(bytes.as_bytes()).unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::Delivery(problem)));
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Proof {
    of: String,
    question: Value,
}

impl SavedInvestigation<Value> for Proof {
    type Saved = String;

    fn save(&self, _: &Value) -> String {
        self.of.clone()
    }

    fn restore(of: String, request: &Value) -> Result<Self> {
        Ok(Self { of, question: request.clone() })
    }
}

#[test]
fn manifest_keeps_nulls_and_omits_only_absent_investigation_provenance() {
    let bytes = concat!(
        r#"{"format_version":102,"capture":{"observation_id":"fixture","revision":null},"#,
        r#""started_at":"2020-01-01T00:00:00Z","finished_at":null,"request":{"budget":1},"#,
        r#""description":null,"status":{"state":"incomplete","reason":"pending"},"#,
        r#""source_queries":0,"read_metrics":null,"directory_synced":false,"files":[],"#,
        r#""references":{"queries":{"required":0,"resolved":0,"unresolved":0},"#,
        r#""plans":{"required":0,"resolved":0,"unresolved":0},"unavailable_payloads":0,"#,
        r#""integrity_complete":false,"complete":false,"activity":null}}"#,
    );
    type Manifest = CollectionManifest<Value, Proof, Value, Value>;
    let mut manifest: Manifest = serde_json::from_str(bytes).unwrap();
    assert!(manifest.references.is_valid());
    assert_eq!(serde_json::to_string(&manifest).unwrap(), bytes);
    // The request stands beside it, so the file says it once and the reader still gets the whole question.
    let proof = Proof { of: "fixture".into(), question: manifest.request.clone() };
    manifest.investigation = Some(proof.clone());
    let expected = bytes.replacen(r#""description":null"#, r#""investigation":"fixture","description":null"#, 1);
    assert_eq!(serde_json::to_string(&manifest).unwrap(), expected);
    assert_eq!(serde_json::from_str::<Manifest>(&expected).unwrap().investigation, Some(proof));
}

#[test]
fn range_keys_keep_the_same_clock_precision_and_focused_key_checks() {
    let from = "2020-01-01T00:00:00.00123+01:00";
    let until = "2019-12-31T23:00:00.00123000Z";
    let range = TelemetryRange::TimeWindow { from: from.into(), until: until.into() };
    assert_eq!(
        serde_json::to_string(&range.canonical().unwrap()).unwrap(),
        r#"{"kind":"time-window","from":"2019-12-31T23:00:00.001230000Z","until":"2019-12-31T23:00:00.001230000Z"}"#,
    );
    assert!(canonical_time("2020-01-01T00:00:00.0000000001Z").is_err());
    assert!(TelemetryRange::Focused { key: "A".repeat(64) }.canonical().is_err());
}

#[test]
fn a_reference_is_of_the_row_with_the_same_source_and_key() {
    let row = |source: &str, key: &str| NativeRecordIdentity::Operational { source: source.into(), key: key.into() };
    let reference = DiagnosticEvidenceRef {
        origin: Default::default(),
        capture: CaptureIdentity { observation_id: "poll".into(), revision: None },
        manifest_sha256: Default::default(),
        source_scope_id: String::new(),
        stream: TelemetryStream::OperationalSamples,
        native_key: row("members", "a"),
        batch_id: String::new(),
        record_id: Default::default(),
        payload_sha256: Default::default(),
        representation_version: 1,
        row_ordinal: 0,
    };
    assert!(reference.is_of(&row("members", "a")));
    assert!(!reference.is_of(&row("members", "b")) && !reference.is_of(&row("waits", "a")));
}
