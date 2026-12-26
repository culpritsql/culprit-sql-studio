//! References to the rows of a look at the server that the collector didn't take: those of a scan, and what is on the
//! screen.
use super::{
    DiagnosticEvidenceRef, EvidenceOrigin, NativeRecordIdentity, REPRESENTATION_VERSION, batch_id, capture_digest,
    invalid,
};
use culprit_model::{CaptureIdentity, Result, locate_error};
use serde::Serialize;

/// One such look. Its rows are named in the same form as the rows of a capture, and each reference says where the row is.
/// Nothing here is made from what a row holds: these rows still have the values of a statement.
#[derive(Clone, Debug)]
pub struct Look {
    origin: EvidenceOrigin,
    id: String,
    source_scope_id: String,
}

impl Look {
    /// `source` is what tells this database from every other one.
    pub fn scan(id: &str, source: &impl Serialize) -> Result<Self> {
        let source_scope_id = capture_digest(&("scan-source-v1", source))?;
        Ok(Self { origin: EvidenceOrigin::Scan, id: id.into(), source_scope_id })
    }

    /// Nobody gave it an ID, because nobody keeps it.
    pub fn live_view(source: &impl Serialize, taken_at: &str) -> Result<Self> {
        let source_scope_id = capture_digest(&("live-source-v1", source))?;
        let id = capture_digest(&("live-view-v1", &source_scope_id, taken_at))?;
        Ok(Self { origin: EvidenceOrigin::LiveView, id, source_scope_id })
    }

    /// `number` is the place of the row among those of its kind.
    pub fn row(&self, native_key: NativeRecordIdentity, number: usize) -> Result<DiagnosticEvidenceRef> {
        let stream = native_key.stream();
        let record_id = match &native_key {
            // As in a capture, the row that defines something is found by what it defines.
            NativeRecordIdentity::QueryDefinition(id) | NativeRecordIdentity::PlanDefinition(id) => id.clone(),
            key => capture_digest(&("look-row-v1", &self.source_scope_id, key, number))?,
        };
        let reference = DiagnosticEvidenceRef {
            origin: self.origin,
            capture: CaptureIdentity { observation_id: self.id.clone(), revision: None },
            manifest_sha256: Default::default(),
            source_scope_id: self.source_scope_id.clone(),
            stream,
            batch_id: batch_id(&self.id, stream)?,
            record_id: record_id.into(),
            payload_sha256: Default::default(),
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
    use crate::{DiagnosticEvidenceRef, EvidenceOrigin, NativeRecordIdentity, ShownStatements};
    use culprit_model::{
        CaptureRevision, NativeIdentity,
        plan::{DefinitionPayload, digest},
    };

    const AT: &str = "2026-11-13T11:00:00Z";

    fn row(look: &Look, number: usize) -> DiagnosticEvidenceRef {
        look.row(NativeRecordIdentity::Runtime(NativeIdentity::new("41")), number).unwrap()
    }

    /// The same row as if a collector had kept it.
    fn captured(look: &DiagnosticEvidenceRef) -> DiagnosticEvidenceRef {
        let mut captured = look.clone();
        captured.origin = EvidenceOrigin::Capture;
        captured.capture.revision =
            Some(CaptureRevision { outbox_id: digest(b"queue"), owner_epoch: "1".into(), sequence: "1".into() });
        (captured.manifest_sha256, captured.payload_sha256) = (digest(b"manifest").into(), digest(b"row").into());
        captured
    }

    #[test]
    fn a_reference_says_whether_its_row_is_in_a_scan_or_only_on_the_screen() {
        let scan = row(&Look::scan("scan-7", &"orders").unwrap(), 3);
        assert_eq!((scan.origin, scan.capture.observation_id.as_str()), (EvidenceOrigin::Scan, "scan-7"));
        assert_eq!((scan.capture.revision.as_ref(), scan.row_ordinal), (None, 3));
        let live = row(&Look::live_view(&"orders", AT).unwrap(), 3);
        assert_eq!(live.origin, EvidenceOrigin::LiveView);
        assert_eq!(serde_json::to_value(&live).unwrap()["origin"], "live-view");
        for reference in [scan, live] {
            assert!(!reference.belongs_to(&reference.capture_ref()), "no archive has it");
            // Only the collector numbers what it keeps.
            let revision = captured(&reference).capture.revision;
            let mut numbered = reference.clone();
            numbered.capture.revision = revision;
            assert!(!numbered.is_valid());
        }
    }

    #[test]
    fn a_row_with_its_values_never_has_a_digest_and_a_masked_one_always_does() {
        for look in [Look::scan("scan-7", &"orders").unwrap(), Look::live_view(&"orders", AT).unwrap()] {
            let reference = row(&look, 0);
            let shown = serde_json::to_value(&reference).unwrap();
            assert!(shown.get("manifest_sha256").is_none() && shown.get("payload_sha256").is_none(), "{shown}");
            assert_eq!(serde_json::from_value::<DiagnosticEvidenceRef>(shown).unwrap(), reference);
            let kept = captured(&reference);
            assert!(kept.is_valid());
            type Digest = fn(&mut DiagnosticEvidenceRef) -> &mut culprit_model::OriginalDigest;
            let digests: [Digest; 2] = [|row| &mut row.manifest_sha256, |row| &mut row.payload_sha256];
            for field in digests {
                let (mut with, mut without) = (reference.clone(), kept.clone());
                *field(&mut with) = digest(b"SELECT 41").into();
                *field(&mut without) = Default::default();
                assert!(!with.is_valid() && !without.is_valid());
            }
        }
    }

    #[test]
    fn a_look_at_another_time_or_at_another_database_has_another_id() {
        let id = |source: &str, at: &str| row(&Look::live_view(&source, at).unwrap(), 0).capture;
        assert_eq!(id("orders", AT), id("orders", AT));
        assert_ne!(id("orders", AT), id("orders", "2026-11-13T11:00:01Z"));
        assert_ne!(id("orders", AT), id("stock", AT));
        let look = Look::live_view(&"orders", AT).unwrap();
        assert_ne!(row(&look, 0).record_id, row(&look, 1).record_id);
    }

    #[test]
    fn a_text_belongs_to_the_numbers_only_out_of_the_same_read() {
        use crate::derived_diagnosis::validation::has_its_definition;
        let sql = DefinitionPayload::from_redacted_text("SELECT ?".into());
        let defined = |look: &Look| look.row(NativeRecordIdentity::QueryDefinition(digest(b"41")), 0).unwrap();
        let scan = Look::scan("scan-7", &"orders").unwrap();
        assert!(has_its_definition(&sql, &[row(&scan, 0), defined(&scan)]));
        assert!(!has_its_definition(&sql, &[row(&scan, 0)]), "nothing defines it");
        for other in [Look::scan("scan-8", &"orders"), Look::scan("scan-7", &"stock"), Look::live_view(&"orders", AT)] {
            assert!(!has_its_definition(&sql, &[row(&scan, 0), defined(&other.unwrap())]));
        }
        let mut kept = captured(&defined(&scan));
        assert!(!has_its_definition(&sql, &[row(&scan, 0), kept.clone()]), "one is in a scan and one in a capture");
        assert!(has_its_definition(&sql, &[captured(&row(&scan, 0)), kept.clone()]));
        kept.manifest_sha256 = digest(b"another capture").into();
        assert!(!has_its_definition(&sql, &[captured(&row(&scan, 0)), kept]));
    }

    /// Such a server has no history. It lists its texts by themselves, or a session has shown them before.
    #[test]
    fn a_server_that_only_counts_can_have_its_texts_in_another_read() {
        use crate::derived_diagnosis::validation::has_its_definition;
        use culprit_model::plan::PayloadUnavailable;
        let sql = DefinitionPayload::from_redacted_text("SELECT ?".into());
        let [counters, texts] = ["counters", "texts"].map(|read| Look::scan("scan-7", &read).unwrap());
        let operational =
            |key: &str| NativeRecordIdentity::Operational { source: "statements".into(), key: key.into() };
        let counted = counters.row(operational("block-1"), 0).unwrap();
        let listed = NativeRecordIdentity::ObjectDefinition { source: "statements".into(), key: "41".into() };
        let listed = texts.row(listed, 0).unwrap();
        let shown = counters.row(operational(ShownStatements::KEY), 1).unwrap();
        for text in [&listed, &shown] {
            assert!(has_its_definition(&sql, &[counted.clone(), text.clone()]));
            assert!(!has_its_definition(&sql, std::slice::from_ref(text)), "a text measures nothing");
            assert!(!has_its_definition(&sql, &[row(&counters, 0), text.clone()]), "a history has its own texts");
            assert!(!has_its_definition(&sql, &[counted.clone(), captured(text)]), "one is in a scan");
        }
        let another = counters.row(operational("block-2"), 2).unwrap();
        assert!(!has_its_definition(&sql, &[counted.clone(), another]), "counters are no text");
        let unknown = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
        assert!(has_its_definition(&unknown, &[counted]) && !has_its_definition(&unknown, &[listed]));
    }

    #[test]
    fn a_row_of_a_capture_is_written_without_an_origin() {
        let kept = captured(&row(&Look::scan("scan-7", &"orders").unwrap(), 0));
        let saved = serde_json::to_value(&kept).unwrap();
        assert!(saved.get("origin").is_none());
        assert_eq!(serde_json::from_value::<DiagnosticEvidenceRef>(saved).unwrap(), kept);
    }
}
