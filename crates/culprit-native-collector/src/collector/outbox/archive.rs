//! Remote archive acknowledgement is independent of publication and remains durable while a baseline stays local.

use super::*;
use culprit_core::evidence::CommittedRange;
use culprit_model::error_detail::{DeliveryProblem, OutboxProblem};
use culprit_model::locate_error;
use culprit_protocol::{OutboxCaptureState, SourceWorkState};
impl Files {
    /// A control record that does not fit waits, with its refusal: archiving the rest makes room for it.
    pub(super) fn next_archive(&mut self) -> Result<(Option<String>, Option<culprit_model::Error>)> {
        let refused = match self.materialize_connection_control() {
            Err(error) if OutboxProblem::refused_for_room(&error) => Some(error),
            result => {
                result?;
                None
            }
        };
        Ok((self.journal.next_archive()?, refused))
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
        if expected.manifest() != manifest || manifest.digest()? != committed.manifest_digest() {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let empty_candidate = self.connection_original_expiry_candidate(manifest)?;
        let extensions = self.extensions.as_ref();
        let empty_original = self.store.journal.commit_archive(
            &capture.identity.observation_id,
            &manifest.range_id,
            committed.manifest_digest(),
            |tx| {
                extensions.on_capture_archived(tx, &capture)?;
                connection_control::archived(tx, manifest, committed.manifest_digest(), empty_candidate.as_deref())
            },
        )?;
        if let Some(original) = empty_original {
            self.remove_capture(&original)?;
        }
        // No await or other Files owner can change the immutable capture between its canonical audit
        // above and this deletion decision. Carry that same prepared range; independent evict still audits.
        self.evict_prepared(committed, expected)?;
        Ok(())
    }
    pub(super) fn quarantine_archive(
        &mut self,
        id: &str,
        rule: Option<&culprit_model::error::NamedRule>,
    ) -> Result<()> {
        let capture = self.journal.capture(id)?;
        if capture.source_work != SourceWorkState::Quiescent {
            return Err(locate_error!(problem(OutboxProblem::SourceUnconfirmed)));
        }
        if capture.state == OutboxCaptureState::Quarantined {
            return Ok(());
        }
        self.quarantine_capture(&capture, capture.charged_bytes, rule)
    }
}
