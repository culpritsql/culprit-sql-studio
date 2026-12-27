//! Archive eviction and operator discard have independent durable intents. Neither clears source debt.

use super::*;
use crate::collector::failure::{io_failure, io_failure_at};
use culprit_collector::delivery::evidence::PreparedRange;
use culprit_core::evidence::CommittedRange;
use culprit_model::error_detail::{DeliveryProblem, OutboxProblem};
use culprit_model::locate_error;
use culprit_protocol::{OutboxCaptureState, SourceWorkState};

impl Files {
    pub(super) fn discard(&mut self, id: &str, quarantined: bool) -> Result<()> {
        self.check_inventory()?;
        if self.journal.pending_discard()?.as_deref() == Some(id) {
            return self.resume_discard();
        }
        if (self.journal.capture(id)?.state == OutboxCaptureState::Quarantined) != quarantined {
            return Err(locate_error!(problem(OutboxProblem::Integrity), "outbox.discard.expected_state"));
        }
        self.journal.check_discard(id)?;
        // Check the whole directory before persisting an intent, even if none of its files has been sealed.
        measure(&self.directory(id)?)?;
        self.resume_discard()?;
        let extensions = self.extensions.as_ref();
        self.store.journal.record_discard(id, |tx, capture| extensions.on_capture_discarded(tx, capture))?;
        self.resume_discard()
    }

    /// Nothing was sent for this reservation, so nothing of it stays. If the process ends in between, recovery finds a
    /// read that never started.
    pub(super) fn withdraw(&mut self, reservation: &Reservation) -> Result<()> {
        let id = &reservation.entry.identity.observation_id;
        let capture = self.journal.capture(id)?;
        if capture.identity != reservation.entry.identity || capture.state != OutboxCaptureState::Capturing {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        if matches!(capture.source_work, SourceWorkState::Active | SourceWorkState::Unconfirmed) {
            return Err(locate_error!(problem(OutboxProblem::SourceUnconfirmed)));
        }
        self.remove_capture_files(id)?;
        self.journal.withdraw(id)
    }

    pub(super) fn resume_discard(&mut self) -> Result<()> {
        let Some(id) = self.journal.pending_discard()? else { return Ok(()) };
        self.journal.check_discard(&id)?;
        self.remove_capture_files(&id)?;
        let extensions = self.extensions.as_ref();
        self.store.journal.complete_discard(&id, |tx, capture| extensions.on_capture_discarded(tx, capture))
    }

    pub(crate) fn eviction_candidate(&self, id: &str) -> Result<Option<bool>> {
        match self.journal.capture(id) {
            Ok(_) => (),
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::MissingCapture)) => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
        if self.journal.is_capture_pinned(id)? {
            return Ok(Some(false));
        }
        Ok(Some(true))
    }
    pub(crate) fn evict(&mut self, committed: &CommittedRange) -> Result<bool> {
        self.evict_using_range(committed, None)
    }
    pub(super) fn evict_prepared(
        &mut self,
        committed: &CommittedRange,
        prepared: PreparedRange<NativeRange>,
    ) -> Result<bool> {
        self.evict_using_range(committed, Some(prepared))
    }
    fn evict_using_range(
        &mut self,
        committed: &CommittedRange,
        prepared: Option<PreparedRange<NativeRange>>,
    ) -> Result<bool> {
        let RevisionAuthority::Recovery { store_id } = &self.authority else {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        };
        if store_id != committed.store_id() {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        let manifest = committed.manifest();
        let capture = match self.journal.capture(&manifest.capture.observation_id) {
            Ok(capture) => capture,
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::MissingCapture)) => {
                return Ok(true);
            }
            Err(error) => return Err(error),
        };
        if capture.identity != manifest.capture {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        if capture.source_work != SourceWorkState::Quiescent {
            return Err(locate_error!(problem(OutboxProblem::SourceUnconfirmed)));
        }
        if capture.state == OutboxCaptureState::Evicting {
            self.resume_eviction()?;
            return Ok(true);
        }
        if self.eviction_candidate(&capture.identity.observation_id)? == Some(false) {
            return Ok(false);
        }
        let expected = match prepared {
            Some(prepared) => prepared,
            None => self.prepare_delivery(
                &capture.identity.observation_id,
                manifest.contract.clone(),
                manifest.advances.clone(),
            )?,
        };
        if expected.directory() != self.directory(&capture.identity.observation_id)? {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        self.check_archived(&capture, &expected, committed)?;
        let extensions = self.extensions.as_ref();
        self.store.journal.commit_begin_eviction(
            &capture.identity.observation_id,
            &manifest.range_id,
            committed.manifest_digest(),
            |tx| extensions.on_capture_evicting(tx, &capture.identity.observation_id),
        )?;
        self.remove_capture(&capture.identity.observation_id)?;
        Ok(true)
    }
    pub(super) fn resume_eviction(&mut self) -> Result<()> {
        let ids = self.journal.evicting()?;
        if ids.len() > 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        for id in ids {
            let capture = self.journal.capture(&id)?;
            if !matches!(self.authority, RevisionAuthority::Recovery { .. })
                || (capture.source_work != SourceWorkState::Quiescent
                    && !self.journal.with_conn(|conn| records::connection_control::is_archived(conn, &id))?)
            {
                return Err(locate_error!(problem(OutboxProblem::Integrity)));
            }
            self.remove_capture(&id)?;
        }
        Ok(())
    }
    pub(super) fn remove_capture_files(&self, id: &str) -> Result<()> {
        let directory = self.directory(id)?;
        if directory.try_exists().map_err(|io| io_failure_at(locate_error!(storage()), &io, &directory))? {
            // The same bounded inventory validation used for recovery rejects unexpected files and links.
            measure(&directory)?;
            for entry in
                fs::read_dir(&directory).map_err(|io| io_failure_at(locate_error!(storage()), &io, &directory))?
            {
                let path = entry.map_err(|io| io_failure(locate_error!(storage()), &io))?.path();
                fs::remove_file(&path).map_err(|io| io_failure_at(locate_error!(storage()), &io, &path))?;
            }
            fs::remove_dir(&directory).map_err(|io| io_failure_at(locate_error!(storage()), &io, &directory))?;
        }
        let captures = self.root.join("captures");
        durable_fs::sync_directory(&captures)
            .map(|_| ())
            .map_err(|io| io_failure_at(locate_error!(storage()), &io, &captures))
    }
    pub(super) fn remove_capture(&mut self, id: &str) -> Result<()> {
        self.remove_capture_files(id)?;
        let extensions = self.extensions.as_ref();
        self.store.journal.commit_remove_capture(
            id,
            |tx| extensions.on_before_remove(tx, id),
            |tx| extensions.on_after_remove(tx),
        )
    }
}
