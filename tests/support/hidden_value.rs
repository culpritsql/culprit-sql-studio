//! A saved definition in two archives that differ only in a value that a reader doesn't see.
use culprit_model::plan::digest;
use culprit_protocol::{DiagnosticEvidenceRef, NativeRecordIdentity, TelemetryStream, batch_id};

pub const TWO_VALUES: [&str; 2] = ["41", "42"];

/// The row of a definition whose text had `value` in its original, in the capture of `beside`. The version of the
/// definition covers the value. The row's ID covers the version, and the digests of the row and of its capture cover both.
pub fn definition_with(value: &str, beside: &DiagnosticEvidenceRef) -> DiagnosticEvidenceRef {
    let covers = |what: &str| digest(format!("{what} of the capture with {value}").as_bytes()).into();
    let stream = TelemetryStream::ObjectDefinitions;
    let reference = DiagnosticEvidenceRef {
        manifest_sha256: covers("manifest"),
        stream,
        native_key: NativeRecordIdentity::ObjectDefinition {
            source: "object-definitions".into(),
            key: digest(b"open_orders"),
        },
        batch_id: batch_id(&beside.capture.observation_id, stream).unwrap(),
        record_id: covers("ID"),
        payload_sha256: covers("row"),
        ..beside.clone()
    };
    assert!(reference.is_valid());
    reference
}

/// Compares what one door shows for the two values, and prints the first place where they differ.
#[track_caller]
pub fn assert_look_the_same(door: &str, [first, other]: [&str; 2]) {
    let same = first.chars().zip(other.chars()).take_while(|(first, other)| first == other).count();
    let differs = |text: &str| text.chars().skip(same.saturating_sub(80)).take(160).collect::<String>();
    let both = [differs(first), differs(other)];
    assert!(first == other, "{door} tells the two values apart: {both:#?}");
}
