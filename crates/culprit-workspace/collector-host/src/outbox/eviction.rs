//! Archive eviction and operator discard have independent durable intents. Neither clears source debt.
use super::*;
use crate::failure::{io_failure, io_failure_at, journal_failure};
use culprit_collector::delivery::evidence::PreparedRange;
use culprit_core::evidence::CommittedRange;
use culprit_model::locate_error;

impl Files {
    pub(super) fn discard_incomplete(&mut self, id: &str) -> Result<()> {
        self.check_inventory()?;
        if self.journal.pending_discard()?.as_deref() == Some(id) {
            return self.resume_discard();
        }
        self.journal.check_discard(id)?;
        // Check the whole directory before persisting an intent, even if none of its files has been sealed.
        measure(&self.directory(id))?;
        self.resume_discard()?;
        self.journal.record_discard(id)?;
        self.resume_discard()
    }

    pub(super) fn resume_discard(&mut self) -> Result<()> {
        let Some(id) = self.journal.pending_discard()? else { return Ok(()) };
        self.journal.check_discard(&id)?;
        self.remove_capture_files(&id)?;
        self.journal.complete_discard(&id)
    }

    pub(crate) fn eviction_candidate(&self, id: &str) -> Result<Option<bool>> {
        match self.journal.capture(id) {
            Ok(_) => (),
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::MissingCapture)) => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
        if journal::is_pinned(&self.journal.conn, id)? {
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
        if expected.directory() != self.directory(&capture.identity.observation_id)
            || expected.manifest() != manifest
            || manifest.digest()? != committed.manifest_digest()
        {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let tx = self
            .store
            .journal
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        journal::Journal::begin_eviction(
            &tx,
            &capture.identity.observation_id,
            &manifest.range_id,
            committed.manifest_digest(),
        )?;
        self.extensions.on_capture_evicting(&tx, &capture.identity.observation_id)?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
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
                    && !connection_control::preidentity_expiry(&self.journal.conn, &capture)?)
            {
                return Err(locate_error!(problem(OutboxProblem::Integrity)));
            }
            self.remove_capture(&id)?;
        }
        Ok(())
    }
    pub(super) fn remove_capture_files(&self, id: &str) -> Result<()> {
        let directory = self.directory(id);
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
        let tx = self
            .store
            .journal
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        self.extensions.on_before_remove(&tx, id)?;
        journal::Journal::remove_evicted(&tx, id)?;
        self.extensions.on_after_remove(&tx)?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
    }
}
