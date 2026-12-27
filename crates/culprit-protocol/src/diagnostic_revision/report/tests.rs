use super::*;
use crate::{REPRESENTATION_VERSION, ShownStatements, TelemetryStream, batch_id, custody::EvidenceOrigin};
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

fn text(capture: &str, native_key: NativeRecordIdentity) -> DiagnosticEvidenceRef {
    let stream = native_key.stream();
    DiagnosticEvidenceRef { stream, batch_id: batch_id(capture, stream).unwrap(), native_key, ..row(capture, 7) }
}

/// A server that only counts lists its texts by themselves. The ones that sessions have shown come with the counters.
#[test]
fn a_report_links_the_texts_of_every_read_that_has_some() {
    let report = |definitions: Vec<DiagnosticEvidenceRef>| DiagnosticReport::<(), NoAnswer>::OriginalObservation {
        observation: row("hour", 0),
        peers: vec![row("hour", 1)],
        left_out: 0,
        definitions,
        compared_with: None,
        verdict: None,
    };
    let listed =
        text("texts", NativeRecordIdentity::ObjectDefinition { source: "statements".into(), key: "41".into() });
    let operational = |key: &str| NativeRecordIdentity::Operational { source: "statements".into(), key: key.into() };
    let shown = text("hour", operational(ShownStatements::KEY));
    let with_texts = report(vec![shown.clone(), listed.clone()]);
    assert!(with_texts.is_valid());
    assert_eq!(with_texts.definitions(), [shown.clone(), listed.clone()]);
    assert!(with_texts.references().eq([&row("hour", 0), &row("hour", 1), &shown, &listed]));
    assert!(report(vec![]).is_valid());
    assert!(!report(vec![row("hour", 2)]).is_valid(), "a measurement that isn't one of its peers is no text");
    assert!(!report(vec![text("hour", operational("block-1"))]).is_valid());
    assert!(!report(vec![listed.clone(), listed]).is_valid());
}

#[test]
fn a_report_about_a_counter_links_the_read_that_it_was_compared_with() {
    let report = |before: DiagnosticEvidenceRef| DiagnosticReport::<(), NoAnswer>::OriginalObservation {
        observation: row("now", 0),
        peers: vec![],
        left_out: 0,
        definitions: vec![],
        compared_with: Some(Box::new(before)),
        verdict: None,
    };
    let compared = report(row("before", 3));
    assert!(compared.is_valid());
    assert_eq!(compared.compared_with(), Some(&row("before", 3)));
    assert!(compared.references().eq([&row("now", 0), &row("before", 3)]));
    assert!(!report(row("now", 3)).is_valid(), "one read has nothing to compare");
}
