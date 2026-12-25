//! References to the rows of a look at the server that the collector didn't take: those of a scan, and what is on the
//! screen.
use super::{
    DiagnosticEvidenceRef, EvidenceOrigin, NativeRecordIdentity, REPRESENTATION_VERSION, batch_id, capture_digest,
    invalid,
};
use culprit_model::{CaptureIdentity, Result, locate_error};
use serde::Serialize;

/// One such look. Its rows are named in the same form as the rows of a capture, and each reference says where the row is.
#[derive(Clone, Debug)]
pub struct Look {
    origin: EvidenceOrigin,
    id: String,
    /// Of everything that was read, so that a changed copy is noticed.
    content_sha256: String,
    source_scope_id: String,
}

impl Look {
    /// `source` is what tells this database from every other one.
    pub fn scan(id: &str, source: &impl Serialize, content: &impl Serialize) -> Result<Self> {
        Ok(Self {
            origin: EvidenceOrigin::Scan,
            id: id.into(),
            content_sha256: capture_digest(content)?,
            source_scope_id: capture_digest(&("scan-source-v1", source))?,
        })
    }

    /// Nobody gave it an ID, because nobody keeps it. The same content has the same one.
    pub fn live_view(source: &impl Serialize, content: &impl Serialize) -> Result<Self> {
        let source_scope_id = capture_digest(&("live-source-v1", source))?;
        let content_sha256 = capture_digest(content)?;
        let id = capture_digest(&("live-view-v1", &source_scope_id, &content_sha256))?;
        Ok(Self { origin: EvidenceOrigin::LiveView, id, content_sha256, source_scope_id })
    }

    /// `number` is the place of the row among those of its kind.
    pub fn row(
        &self,
        native_key: NativeRecordIdentity,
        number: usize,
        row: &impl Serialize,
    ) -> Result<DiagnosticEvidenceRef> {
        let stream = native_key.stream();
        let reference = DiagnosticEvidenceRef {
            origin: self.origin,
            capture: CaptureIdentity { observation_id: self.id.clone(), revision: None },
            manifest_sha256: self.content_sha256.clone(),
            source_scope_id: self.source_scope_id.clone(),
            stream,
            batch_id: batch_id(&self.id, stream)?,
            record_id: capture_digest(&("look-row-v1", &self.source_scope_id, &native_key, number))?,
            payload_sha256: capture_digest(row)?,
            representation_version: REPRESENTATION_VERSION,
            row_ordinal: u32::try_from(number).map_err(|_| locate_error!(invalid()))?,
            native_key,
        };
        reference.is_valid().then_some(reference).ok_or_else(|| locate_error!(invalid()))
    }
}

#[cfg(test)]
mod tests {
    use super::Look;
    use crate::{DiagnosticEvidenceRef, EvidenceOrigin, NativeRecordIdentity};
    use culprit_model::{CaptureRevision, NativeIdentity};

    fn row(look: &Look, number: usize) -> DiagnosticEvidenceRef {
        look.row(NativeRecordIdentity::Runtime(NativeIdentity::new("41")), number, &("row", number)).unwrap()
    }

    #[test]
    fn a_reference_says_whether_its_row_is_in_a_scan_or_only_on_the_screen() {
        let scan = row(&Look::scan("scan-7", &"orders", &["everything"]).unwrap(), 3);
        assert_eq!((scan.origin, scan.capture.observation_id.as_str()), (EvidenceOrigin::Scan, "scan-7"));
        assert_eq!((scan.capture.revision.as_ref(), scan.row_ordinal), (None, 3));
        let live = row(&Look::live_view(&"orders", &["everything"]).unwrap(), 3);
        assert_eq!(live.origin, EvidenceOrigin::LiveView);
        assert_eq!(serde_json::to_value(&live).unwrap()["origin"], "live-view");
        for reference in [scan, live] {
            assert!(!reference.belongs_to(&reference.capture_ref()), "no archive has it");
            let mut in_a_queue = reference.clone();
            in_a_queue.capture.revision =
                Some(CaptureRevision { outbox_id: "queue".into(), owner_epoch: "1".into(), sequence: "1".into() });
            assert!(!in_a_queue.is_valid());
            // Named as the row of a capture, it lacks its place in the queue.
            assert!(!DiagnosticEvidenceRef { origin: EvidenceOrigin::Capture, ..reference }.is_valid());
            assert!(DiagnosticEvidenceRef { origin: EvidenceOrigin::Capture, ..in_a_queue }.is_valid());
        }
    }

    #[test]
    fn the_same_screen_has_the_same_id_and_another_one_does_not() {
        let id = |source: &str, content: &str| row(&Look::live_view(&source, &content).unwrap(), 0).capture;
        assert_eq!(id("orders", "one"), id("orders", "one"));
        assert_ne!(id("orders", "one"), id("orders", "two"));
        assert_ne!(id("orders", "one"), id("stock", "one"));
        let look = Look::live_view(&"orders", &"one").unwrap();
        assert_ne!(row(&look, 0).record_id, row(&look, 1).record_id);
    }

    #[test]
    fn a_row_of_a_capture_is_written_without_an_origin() {
        let mut captured = row(&Look::scan("scan-7", &"orders", &"everything").unwrap(), 0);
        assert_eq!(serde_json::to_value(&captured).unwrap()["origin"], "scan");
        captured.origin = EvidenceOrigin::Capture;
        let saved = serde_json::to_value(&captured).unwrap();
        assert!(saved.get("origin").is_none());
        assert_eq!(serde_json::from_value::<DiagnosticEvidenceRef>(saved).unwrap(), captured);
    }
}
