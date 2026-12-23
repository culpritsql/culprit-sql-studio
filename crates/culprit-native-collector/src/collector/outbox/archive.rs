//! Remote archive acknowledgement is independent of publication and remains durable while a baseline stays local.

use super::*;
use culprit_collector::delivery::evidence::PreparedRange;
use culprit_core::evidence::CommittedRange;
use culprit_model::error_detail::{DeliveryProblem, OutboxProblem};
use culprit_model::locate_error;
use culprit_protocol::{OutboxCaptureState, SourceWorkState};
impl Files {
    /// A control record that does not fit waits, with its refusal: archiving the rest makes room for it.
    pub(super) fn next_archive(&mut self, limit: u32) -> Result<(Vec<String>, Option<culprit_model::Error>)> {
        let mut refused = None;
        for _ in 0..limit {
            match self.materialize_connection_control() {
                Ok(Some(_)) => (),
                Ok(None) => break,
                Err(error) if OutboxProblem::refused_for_room(&error) => {
                    refused = Some(error);
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        Ok((self.journal.next_archive(limit)?, refused))
    }
    pub(crate) fn archive_range(&self, id: &str) -> Result<Option<String>> {
        self.journal.archive_range(id)
    }
    pub(crate) fn mark_archived(&mut self, committed: &CommittedRange) -> Result<()> {
        if !matches!(&self.authority,RevisionAuthority::Recovery{store_id} if store_id==committed.store_id()) {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        let manifest = committed.manifest();
        let capture = match self.journal.capture(&manifest.capture.observation_id) {
            Ok(capture) => capture,
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::MissingCapture)) => {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if capture.source_work != SourceWorkState::Quiescent {
            return Err(locate_error!(problem(OutboxProblem::SourceUnconfirmed)));
        }
        let expected = self.prepare_delivery(
            &capture.identity.observation_id,
            manifest.contract.clone(),
            manifest.advances.clone(),
        )?;
        self.check_archived(&capture, &expected, committed)?;
        let extensions = self.extensions.as_ref();
        self.store.journal.commit_archive(
            &capture.identity.observation_id,
            &manifest.range_id,
            committed.manifest_digest(),
            |tx| extensions.on_capture_archived(tx, &capture),
        )?;
        // No await or other Files owner can change the immutable capture between its canonical audit
        // above and this deletion decision. Carry that same prepared range; independent evict still audits.
        self.evict_prepared(committed, expected)?;
        self.retire_attempts()?;
        Ok(())
    }
    /// The files are as they were sealed, but this version prepares another range from them than the archive has.
    /// Neither copy is changed or deleted.
    pub(super) fn check_archived(
        &mut self,
        capture: &repository::Capture,
        expected: &PreparedRange<NativeRange>,
        committed: &CommittedRange,
    ) -> Result<()> {
        if expected.manifest() == committed.manifest() && expected.manifest().digest()? == committed.manifest_digest() {
            return Ok(());
        }
        let error = locate_error!(problem(OutboxProblem::Integrity), "outbox.archive.manifest_matches");
        let rule = crate::collector::quarantine::code_rule(&error);
        self.quarantine_capture(capture, capture.charged_bytes, rule.as_ref())?;
        Err(error)
    }
    pub(super) fn is_quarantined(&self, id: &str) -> Result<bool> {
        match self.journal.capture(id) {
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::MissingCapture)) => {
                Ok(false)
            }
            capture => Ok(capture?.state == OutboxCaptureState::Quarantined),
        }
    }
    pub(super) fn quarantine_archive(
        &mut self,
        id: &str,
        rule: Option<&culprit_model::error::NamedRule>,
    ) -> Result<bool> {
        let capture = match self.journal.capture(id) {
            Ok(capture) => capture,
            // An operator discarded it, and its delivery only noticed the missing files afterwards.
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::MissingCapture)) => {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        if capture.source_work != SourceWorkState::Quiescent {
            return Err(locate_error!(problem(OutboxProblem::SourceUnconfirmed)));
        }
        if capture.state == OutboxCaptureState::Quarantined {
            return Ok(false);
        }
        self.quarantine_capture(&capture, capture.charged_bytes, rule)?;
        Ok(true)
    }
}
