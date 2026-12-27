//! What a reader without the originals can work out alone, and why no name may cover a digest.
//!
//! The capture here holds one view, and the only value in it is hidden: `... WHERE tax_number = ?`. The reader sees the
//! masked text, every name and time, the place of the row, and how Culprit writes its files. So for each tax number that
//! exists, the reader can compute, without any secret:
//!
//! 1. the digest of the text with that number, and the version of the view, which covers the digest,
//! 2. the ID of the row, which covers the version, and the digest of the row, which covers both,
//! 3. the digest of the file with that row, and the digest of the manifest that lists the file.
//!
//! Whatever covers the manifest's digest is different for each number. If somebody is shown such a thing, whether it's the ID
//! of a capture, of an incident or of an analysis, then exactly one number fits it, and that is the hidden one. There are few
//! enough tax numbers, dates of birth and phone numbers to try them all.
use super::DiagnosticEvidenceRef;
use crate::{
    ExportedRecord, NativeRecordIdentity, TelemetryStream, batch_id, capture_digest, capture_id,
    custody::{EXPORT_FORMAT_VERSION, REPRESENTATION_VERSION},
    query_definitions::{ObjectDefinitionRecord, VersionedDefinition},
};
use culprit_model::{
    CaptureIdentity, CaptureRevision, OriginalDigest, Result, advice_sql::for_any_reader, plan::digest,
};
use serde::Serialize;
use std::collections::BTreeSet;

const NUMBERS: [&str; 4] = ["1000000001", "1000000002", "1000000003", "1000000004"];

#[derive(Clone, Serialize)]
struct View {
    name: &'static str,
    text: &'static str,
    original_sha256: OriginalDigest,
}

impl VersionedDefinition for View {
    fn key(&self) -> Result<String> {
        capture_id(&self.name)
    }
    fn is_valid(&self) -> bool {
        self.original_sha256.is_valid()
    }
    fn redact(&mut self, _: &culprit_model::Profile) -> Result<()> {
        Ok(())
    }
}

type Row = ExportedRecord<ObjectDefinitionRecord<View>>;
type Kept = (Row, DiagnosticEvidenceRef);

/// All that the collector writes about the view, with this number in its text.
fn kept_with(number: &str) -> Kept {
    kept_as("reading-1", 0, number)
}

fn kept_as(observation_id: &str, row_ordinal: u32, number: &str) -> Kept {
    let original = format!("CREATE VIEW one_person AS SELECT * FROM people WHERE tax_number = '{number}'");
    let text = "CREATE VIEW one_person AS SELECT * FROM people WHERE tax_number = ?";
    let view = View { name: "one_person", text, original_sha256: digest(original.as_bytes()).into() };
    let record = ObjectDefinitionRecord::new("views".into(), view).unwrap();
    let capture = CaptureIdentity {
        observation_id: observation_id.into(),
        revision: Some(CaptureRevision { outbox_id: "box".into(), owner_epoch: "1".into(), sequence: "1".into() }),
    };
    let (stream, source_scope_id) = (TelemetryStream::ObjectDefinitions, digest(b"scope"));
    let native_key = NativeRecordIdentity::ObjectDefinition { source: record.source.clone(), key: record.key.clone() };
    let record_id: OriginalDigest = capture_digest(&(&source_scope_id, &record.key, &record.version)).unwrap().into();
    let row = ExportedRecord {
        format_version: EXPORT_FORMAT_VERSION,
        representation_version: REPRESENTATION_VERSION,
        capture: capture.clone(),
        batch_id: batch_id(observation_id, stream).unwrap(),
        record_id: Some(record_id.clone()),
        record,
    };
    let file = [serde_json::to_vec(&row).unwrap(), b"\n".to_vec()].concat();
    let reference = DiagnosticEvidenceRef {
        origin: Default::default(),
        capture: capture.clone(),
        manifest_sha256: capture_digest(&(&capture, digest(&file), file.len())).unwrap().into(),
        source_scope_id,
        stream,
        native_key,
        batch_id: row.batch_id.clone(),
        record_id,
        payload_sha256: row.payload_sha256().unwrap().into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal,
    };
    assert!(reference.is_valid());
    (row, reference)
}

/// How many of the numbers a reader is left with after comparing `shown` with what each of them would give.
fn fitting<T: PartialEq>(shown: impl Fn(&Kept) -> T) -> usize {
    let hidden = shown(&kept_with(NUMBERS[2]));
    NUMBERS.iter().filter(|number| shown(&kept_with(number)) == hidden).count()
}

fn seen(value: &impl Serialize) -> String {
    for_any_reader(|| serde_json::to_string(value).unwrap())
}

#[test]
fn no_name_tells_which_number_a_view_had_and_every_proof_would() {
    assert!(!NUMBERS.iter().any(|number| seen(&kept_with(number)).contains(number)));
    assert_eq!(fitting(seen), NUMBERS.len(), "the row and its reference");
    assert_eq!(fitting(|(_, row)| row.key().unwrap()), NUMBERS.len(), "the name of the row");
    assert_eq!(fitting(|(_, row)| row.capture_ref().key().unwrap()), NUMBERS.len(), "the name of the capture");
    assert_eq!(fitting(|(_, row)| row.without_digests().key().unwrap()), NUMBERS.len(), "as the reader has it");

    // This is the attack. It works on everything that covers a digest, so all of it has the type that withholds itself.
    let proofs: [fn(&Kept) -> OriginalDigest; 7] = [
        |(row, _)| row.record.fact.original_sha256.clone(),
        |(row, _)| row.record.version.clone(),
        |(_, row)| row.record_id.clone(),
        |(_, row)| row.payload_sha256.clone(),
        |(_, row)| row.manifest_sha256.clone(),
        |(_, row)| row.proof().unwrap(),
        |(_, row)| row.capture_ref().proof().unwrap(),
    ];
    for (place, proof) in proofs.into_iter().enumerate() {
        assert_eq!(fitting(proof), 1, "{place}: it tells the number, so it's a proof");
        assert_eq!(fitting(|kept| seen(&proof(kept))), NUMBERS.len(), "{place}: nobody is shown it");
    }
}

#[test]
fn a_reader_who_has_a_name_finds_it_again_in_what_is_stored() {
    let (_, row) = kept_with(NUMBERS[0]);
    let sent = row.without_digests();
    assert_eq!(sent.key().unwrap(), row.key().unwrap());
    assert_eq!(sent.capture_ref().key().unwrap(), row.capture_ref().key().unwrap());
    assert_eq!(for_any_reader(|| row.key().unwrap()), row.key().unwrap(), "whoever asks for it");
}

#[test]
fn a_row_that_was_exchanged_under_the_same_name_is_another_row() {
    let ((_, row), (_, exchanged)) = (kept_with(NUMBERS[0]), kept_with(NUMBERS[1]));
    assert_eq!(row.key().unwrap(), exchanged.key().unwrap());
    assert_eq!(row.capture_ref().key().unwrap(), exchanged.capture_ref().key().unwrap());
    assert!(!exchanged.means(&row) && !exchanged.capture_ref().means(&row.capture_ref()));
    assert!(!exchanged.belongs_to(&row.capture_ref()) && !exchanged.is_of_the_read_of(&row));
    assert_ne!(row.proof().unwrap(), exchanged.proof().unwrap());
    assert_ne!(row.capture_ref().proof().unwrap(), exchanged.capture_ref().proof().unwrap());
}

#[test]
fn rows_that_differ_only_in_what_they_hide_never_fall_together() {
    let rows = [("reading-1", 0), ("reading-1", 1), ("reading-2", 0)]
        .iter()
        .flat_map(|(capture, place)| NUMBERS.map(|number| kept_as(capture, *place, number).1))
        .collect::<Vec<_>>();
    let names = rows.iter().map(|row| row.key().unwrap()).collect::<BTreeSet<_>>();
    assert_eq!(names.len(), 3, "each read has its own ID, and each row in it its own number");
    let captures = rows.iter().map(|row| row.capture_ref().key().unwrap()).collect::<BTreeSet<_>>();
    assert_eq!(captures.len(), 2);
}
