use super::*;
use crate::{REPRESENTATION_VERSION, TelemetryStream, batch_id, custody::EvidenceOrigin};
use culprit_model::{CaptureIdentity, CaptureRevision, Digest, NativeIdentity};

struct NoAnswer;

impl NativeAnswer for NoAnswer {
    fn inputs(&self) -> DiagnosticInputs<'_> {
        unreachable!("there is none")
    }
    fn roles_are_valid(&self) -> bool {
        false
    }
    fn came_in_time(&self) -> bool {
        unreachable!("there is none")
    }
}

fn row(capture: &str, ordinal: u32) -> DiagnosticEvidenceRef {
    let digest = |name: String| Digest::sha256(name.as_bytes()).into_string();
    let stream = TelemetryStream::QueryRuntime;
    DiagnosticEvidenceRef {
        manifest_sha256: digest(capture.into()).into(),
        source_scope_id: digest("history".into()),
        stream,
        native_key: NativeRecordIdentity::Runtime(NativeIdentity::new(ordinal.to_string())),
        batch_id: batch_id(capture, stream).unwrap(),
        record_id: digest(format!("{capture} {ordinal}")).into(),
        payload_sha256: digest(format!("payload of {capture} {ordinal}")).into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: ordinal,
        capture: CaptureIdentity {
            observation_id: capture.into(),
            revision: Some(CaptureRevision { outbox_id: "box".into(), owner_epoch: "1".into(), sequence: "1".into() }),
        },
        origin: EvidenceOrigin::Capture,
    }
}

#[test]
fn a_report_links_the_texts_that_another_capture_has() {
    let report = |definitions: Vec<DiagnosticEvidenceRef>| DiagnosticReport::<(), NoAnswer>::OriginalObservation {
        observation: row("hour", 0),
        peers: vec![row("hour", 1)],
        left_out: 0,
        definitions,
        verdict: None,
    };
    let with_text = report(vec![row("texts", 0)]);
    assert!(with_text.is_valid());
    assert_eq!(with_text.definitions(), [row("texts", 0)]);
    assert!(with_text.references().eq([&row("hour", 0), &row("hour", 1), &row("texts", 0)]));
    assert!(report(vec![]).is_valid());
    assert!(!report(vec![row("hour", 2)]).is_valid(), "what the hour's own capture has isn't a text of another one");
    assert!(!report(vec![row("texts", 0), row("texts", 0)]).is_valid());
}
