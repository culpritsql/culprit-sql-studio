//! The selected original body comes from the same canonical verification pass, before any receipt is returned.

use super::*;
use crate::collector::outbox::artifacts::{CanonicalRows, MAX_CANONICAL_ROWS, VerificationObserver};
use culprit_model::{error_detail::OutboxProblem, locate_error};
use culprit_protocol::{DiagnosticCaptureRef, OutboxCaptureState};

pub(in crate::collector::diagnostics::store) enum RowSelection {
    All,
    Diagnostic,
    SharedOwner,
}

struct DiagnosticRows {
    rows: CanonicalRows,
    selection: RowSelection,
    selected: bool,
    focus: Option<SourceReadFocus>,
}
impl DiagnosticRows {
    fn select(
        &mut self,
        source: &CollectionDescription,
        investigation: Option<&DiagnosticInvestigationLineage>,
    ) -> Result<()> {
        self.selected = match self.selection {
            RowSelection::All => true,
            RowSelection::Diagnostic => {
                !source.observation.is_source_read_result() || source_read_retains_rows(source, investigation)?
            }
            RowSelection::SharedOwner => source.is_shared_resource_poll(),
        };
        self.focus = if matches!(self.selection, RowSelection::Diagnostic) && self.selected {
            source_read_result_focus(source, investigation)?.cloned()
        } else {
            None
        };
        Ok(())
    }

    fn retains(&self, row: &ExportedRecord) -> bool {
        self.selected && self.focus.as_ref().is_none_or(|focus| focus.retains_result_record(&row.record))
    }
}

impl VerificationObserver for DiagnosticRows {
    fn manifest(&mut self, manifest: &CollectionManifest) -> Result<()> {
        self.select(
            manifest
                .description
                .as_ref()
                .ok_or_else(|| locate_error!(integrity(), "outbox.diagnostic_rows.source_present"))?,
            manifest.investigation.as_ref(),
        )
    }

    fn row(&mut self, row: &ExportedRecord, ordinal: u32) -> Result<()> {
        if self.retains(row) && !self.rows.retain(row, ordinal) {
            return Err(locate_error!(integrity(), "outbox.diagnostic_rows.retained_rows_bounded"));
        }
        Ok(())
    }
}

pub(super) fn select_diagnostic_references(
    source: &CollectionDescription,
    investigation: Option<&DiagnosticInvestigationLineage>,
    rows: &[DiagnosticInputRow],
) -> Result<Vec<DiagnosticInputRow>> {
    let mut selection = DiagnosticRows {
        rows: CanonicalRows::new(MAX_CANONICAL_ROWS),
        selection: RowSelection::Diagnostic,
        selected: false,
        focus: None,
    };
    selection.select(source, investigation)?;
    Ok(rows.iter().filter(|row| selection.retains(&row.row)).cloned().collect())
}

impl CaptureStore {
    pub(in crate::collector::diagnostics::store) fn validated_rows(
        &mut self,
        id: &str,
        selection: RowSelection,
    ) -> Result<(ValidatedCapture, CanonicalRows)> {
        let mut read =
            DiagnosticRows { rows: CanonicalRows::new(MAX_CANONICAL_ROWS), selection, selected: false, focus: None };
        let mut capture = self.journal.capture(id)?;
        if capture.state != OutboxCaptureState::Quarantined {
            match self.validated_capture_observed(&capture, None, &mut read) {
                Ok(validated) => return Ok((validated, read.rows)),
                Err(error) => {
                    capture = self.journal.capture(id)?;
                    if capture.state != OutboxCaptureState::Quarantined {
                        return Err(error);
                    }
                    self.losses.quarantined.push((id.to_owned(), capture.quarantine_rule));
                }
            }
        }
        // It is damaged, or the archive has lost it, and this copy is an operator's now. Diagnoses go on without it.
        Err(locate_error!(OutboxProblem::MissingCapture.error()))
    }
}

pub(super) fn referenced_rows(
    parent: &DiagnosticCaptureRef,
    source: &CollectionDescription,
    rows: CanonicalRows,
    investigation: Option<&DiagnosticInvestigationLineage>,
) -> Result<Vec<DiagnosticInputRow>> {
    let (records, ordinals) = rows.into_parts();
    positioned_references(parent, source, ordinals.into_iter().zip(records).collect(), investigation)
}

#[cfg(test)]
mod tests {
    use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};

    use super::*;

    fn originals() -> (DiagnosticCaptureRef, CollectionDescription, Vec<ExportedRecord>) {
        let (source, records) = crate::capture_fixtures::activity::activity_evidence_cases()
            .into_iter()
            .find(|(_, rows)| rows.len() > 1)
            .unwrap();
        let capture = CaptureIdentity {
            observation_id: "a".repeat(32),
            revision: Some(CaptureRevision {
                outbox_id: "b".repeat(32),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        };
        let parent = DiagnosticCaptureRef {
            capture: capture.clone(),
            manifest_sha256: digest(b"structural-row-position-test").into(),
            source_scope_id: source.captured_range().unwrap().scope_id,
        };
        let rows = records.into_iter().map(|record| ExportedRecord::new(&source, &capture, record).unwrap()).collect();
        (parent, source, rows)
    }

    #[test]
    fn an_original_ordinal_is_never_replaced_by_a_filtered_buffers_index() {
        let (parent, source, rows) = originals();
        let mut all = CanonicalRows::new(MAX_CANONICAL_ROWS);
        for (ordinal, row) in rows.iter().enumerate() {
            assert!(all.retain(row, ordinal as u32));
        }
        let references = referenced_rows(&parent, &source, all, None).unwrap();
        assert_eq!(references[0].reference.row_ordinal, 0);
        assert_eq!(references[1].reference.row_ordinal, 1);
        let mut filtered = CanonicalRows::new(MAX_CANONICAL_ROWS);
        assert!(filtered.retain(&rows[1], 1));
        assert!(
            referenced_rows(&parent, &source, filtered, None).is_err(),
            "a later row cannot be resigned as the first row merely because it is the only retained body"
        );
    }

    #[test]
    fn a_full_buffer_refuses_more_rows_without_replacing_the_original_or_its_position() {
        let (_, _, rows) = originals();
        let mut bounded = CanonicalRows::new(1);
        assert!(bounded.retain(&rows[0], 0));
        assert!(!bounded.retain(&rows[1], 1));
        let (retained, ordinals) = bounded.into_parts();
        assert_eq!(retained.len(), 1);
        assert_eq!(ordinals, [0]);
        assert_eq!(retained[0].payload_sha256().unwrap(), rows[0].payload_sha256().unwrap());
    }

    #[tokio::test]
    async fn a_missing_source_in_diagnostic_rows_quarantines_and_the_capture_counts_as_missing() {
        let temporary = tempfile::tempdir().unwrap();
        let (root, mut outbox) = crate::collector::outbox::tests::box_at(&temporary);
        let mut manifest = crate::collector::outbox::tests::complete(&mut outbox).await;
        let id = manifest.capture.observation_id.clone();
        manifest.description = None;
        let path = root.join("captures").join(&id).join("manifest.json");
        std::fs::write(path, serde_json::to_vec(&manifest).unwrap()).unwrap();

        for told in [1, 0] {
            let observation_id = id.clone();
            let read = || {
                move |files: &mut Files| {
                    let read = files.validated_rows(&observation_id, RowSelection::Diagnostic).map(|_| ());
                    Ok((read, std::mem::take(&mut files.losses)))
                }
            };
            let (read, losses) = outbox.files.run(read).await.unwrap();
            let missing = Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::MissingCapture));
            assert_eq!(read.unwrap_err().detail, missing);
            assert_eq!(losses.quarantined.len(), told, "whoever finds it says so once");
            let rules = losses.quarantined.iter().map(|(capture, rule)| (capture, rule.as_ref().unwrap().to_string()));
            assert!(rules.into_iter().all(|found| found == (&id, "outbox.diagnostic_rows.source_present".to_owned())));
        }
        let status = outbox.status(1, None).await.unwrap();
        assert_eq!(status.entries[0].capture.observation_id, id);
        assert_eq!(status.entries[0].state, OutboxCaptureState::Quarantined);
    }
}
