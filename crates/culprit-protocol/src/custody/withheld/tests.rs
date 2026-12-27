use crate::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeRecordIdentity, TelemetryStream, batch_id,
    custody::{Look, REPRESENTATION_VERSION},
};
use culprit_model::{
    AdviceDisclosure, CaptureIdentity, CaptureRevision, NativeIdentity, OriginalDigest, Roster,
    advice_sql::with_roster_presentation, plan::digest,
};
use serde::Serialize;
use serde_json::{Value, json};

fn kept(row: &[u8]) -> DiagnosticEvidenceRef {
    let stream = TelemetryStream::QueryRuntime;
    DiagnosticEvidenceRef {
        origin: Default::default(),
        capture: CaptureIdentity {
            observation_id: "reading-1".into(),
            revision: Some(CaptureRevision { outbox_id: "box".into(), owner_epoch: "1".into(), sequence: "1".into() }),
        },
        manifest_sha256: digest(&[b"manifest of ", row].concat()).into(),
        source_scope_id: digest(b"scope"),
        stream,
        native_key: NativeRecordIdentity::Runtime(NativeIdentity::new("41")),
        batch_id: batch_id("reading-1", stream).unwrap(),
        record_id: digest(b"41").into(),
        payload_sha256: digest(row).into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 0,
    }
}

fn shown_with(disclosure: AdviceDisclosure, value: &impl Serialize) -> Value {
    with_roster_presentation(&Roster::new([], &[]).unwrap(), disclosure, || json!(value))
}

#[test]
fn only_a_reader_with_the_originals_gets_the_digests_of_a_row_and_of_its_capture() {
    let row = kept(b"row");
    for (value, digests) in [
        (json!(row), vec!["manifest_sha256", "payload_sha256", "record_id"]),
        (json!(row.capture_ref()), vec!["manifest_sha256"]),
    ] {
        assert!(digests.iter().all(|name| value[name] != "withheld"), "what is stored keeps them");
    }
    assert_eq!(shown_with(AdviceDisclosure::Granted, &row), json!(row));
    let shown = shown_with(AdviceDisclosure::Redacted, &row);
    for name in ["manifest_sha256", "payload_sha256", "record_id"] {
        assert_eq!(shown[name], "withheld", "{name}");
    }
    assert_eq!(shown, json!(row.without_digests()), "everything else stays");
    let shown = shown_with(AdviceDisclosure::Redacted, &row.capture_ref());
    assert_eq!(shown, json!(row.capture_ref().without_digests()));
}

#[test]
fn a_row_of_a_scan_has_only_its_id_to_withhold() {
    let look = Look::scan("scan-7", &"orders").unwrap();
    let row = look.row(NativeRecordIdentity::Runtime(NativeIdentity::new("41")), 0).unwrap();
    let shown = shown_with(AdviceDisclosure::Redacted, &row);
    assert_eq!(shown, json!(row.without_digests()));
    assert_eq!(shown["record_id"], "withheld");
    assert!(shown.get("manifest_sha256").is_none() && shown.get("payload_sha256").is_none(), "{shown}");
    let sent: DiagnosticEvidenceRef = serde_json::from_value(shown).unwrap();
    assert!(!row.are_digests_withheld() && sent.are_digests_withheld() && sent.can_be_opened() && sent.means(&row));
}

#[test]
fn a_reader_opens_a_row_without_its_digests_and_never_with_only_some_of_them() {
    let row = kept(b"row");
    let sent: DiagnosticEvidenceRef = serde_json::from_value(shown_with(AdviceDisclosure::Redacted, &row)).unwrap();
    assert!(sent.are_digests_withheld() && sent.can_be_opened() && sent.means(&row));
    assert!(!sent.is_valid(), "nothing is stored with it");
    assert_eq!(sent.key().unwrap(), row.key().unwrap(), "both name the same row");
    assert!(row.can_be_opened() && row.means(&row));

    type Digest = fn(&mut DiagnosticEvidenceRef) -> &mut OriginalDigest;
    let digests: [Digest; 3] =
        [|row| &mut row.manifest_sha256, |row| &mut row.payload_sha256, |row| &mut row.record_id];
    for field in digests {
        let mut half = row.clone();
        *field(&mut half) = OriginalDigest::withheld();
        assert!(!half.can_be_opened() && !half.are_digests_withheld() && !half.means(&row));
        assert!(half.key().is_err());
        let mut wrong = row.clone();
        *field(&mut wrong) = digest(b"another one").into();
        assert!(wrong.can_be_opened() && !wrong.means(&row), "a digest that was sent is compared");
    }
    let mut elsewhere = sent.clone();
    elsewhere.row_ordinal = 1;
    assert!(!elsewhere.means(&row));
    let mut unnamed = sent;
    unnamed.batch_id.clear();
    assert!(!unnamed.can_be_opened());
}

#[test]
fn a_reader_asks_for_a_capture_without_its_digest() {
    let capture = kept(b"row").capture_ref();
    let sent: DiagnosticCaptureRef = serde_json::from_value(shown_with(AdviceDisclosure::Redacted, &capture)).unwrap();
    assert!(sent.can_be_opened() && sent.means(&capture) && !sent.is_valid());
    assert!(
        !DiagnosticCaptureRef { manifest_sha256: digest(b"another one").into(), ..capture.clone() }.means(&capture)
    );
    let unnamed = DiagnosticCaptureRef { source_scope_id: String::new(), ..sent };
    assert!(!unnamed.can_be_opened() && !unnamed.means(&capture));
}
