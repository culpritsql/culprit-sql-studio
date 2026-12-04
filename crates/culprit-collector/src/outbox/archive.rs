//! Remote archive acknowledgement is independent of publication and remains durable while a baseline stays local.
use super::*;
use crate::failure::journal_failure;
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_model::locate_error;
impl Files {
    pub(super) fn next_archive(&mut self) -> Result<Option<String>> {
        self.materialize_connection_control()?;
        self.journal.next_archive()
    }
    pub(super) fn archive_range(&self, id: &str) -> Result<Option<String>> {
        self.journal.archive_range(id)
    }
    pub(super) fn mark_archived(&mut self, committed: &CommittedRange) -> Result<()> {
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
        let tx = self
            .journal
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        journal::Journal::record_archive(
            &tx,
            &capture.identity.observation_id,
            &manifest.range_id,
            committed.manifest_digest(),
        )?;
        if capture.request.collection() == TelemetryCollection::Diagnostics {
            tx.execute("DELETE FROM diagnostic_pins WHERE owner IN (SELECT 'head:' || controller_key FROM diagnostic_heads WHERE observation_id=?1)", [&capture.identity.observation_id]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        }
        tx.execute(
            "DELETE FROM diagnostic_pins WHERE owner=?1",
            [format!("derived:{}", capture.identity.observation_id)],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        investigations::retirement::archived(&tx, &capture.identity.observation_id)?;
        super::automatic_synthesis::archived(&tx, &capture.identity.observation_id)?;
        let empty_original =
            connection_control::archived(&tx, manifest, committed.manifest_digest(), empty_candidate.as_deref())?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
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
