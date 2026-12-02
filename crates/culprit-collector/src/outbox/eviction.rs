//! A durable deletion intent is written only after an exact remote commit. Source debt is never discarded.
use super::*;
use crate::delivery::evidence::PreparedRange;
use crate::failure::{io_failure, io_failure_at, sqlite_failure};
use culprit_core::locate_error;
use culprit_evidence::delivery::recovery::CommittedRange;
use rusqlite::params;

impl Files {
    pub(super) fn eviction_candidate(&self, id: &str) -> Result<Option<bool>> {
        match self.journal.capture(id) {
            Ok(_) => (),
            Err(error) if error.detail == Some(culprit_core::ErrorDetail::Outbox(OutboxProblem::MissingCapture)) => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
        if investigations::journal::is_pinned(&self.journal.conn, id)? {
            return Ok(Some(false));
        }
        Ok(Some(true))
    }
    pub(super) fn evict(&mut self, committed: &CommittedRange) -> Result<bool> {
        self.evict_using_range(committed, None)
    }
    pub(super) fn evict_prepared(&mut self, committed: &CommittedRange, prepared: PreparedRange) -> Result<bool> {
        self.evict_using_range(committed, Some(prepared))
    }
    fn evict_using_range(&mut self, committed: &CommittedRange, prepared: Option<PreparedRange>) -> Result<bool> {
        let RevisionAuthority::Recovery { store_id } = &self.authority else {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        };
        if store_id != committed.store_id() {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        let manifest = committed.manifest();
        let capture = match self.journal.capture(&manifest.capture.observation_id) {
            Ok(capture) => capture,
            Err(error) if error.detail == Some(culprit_core::ErrorDetail::Outbox(OutboxProblem::MissingCapture)) => {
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
        if expected.directory != self.directory(&capture.identity.observation_id)
            || expected.manifest() != manifest
            || manifest.digest()? != committed.manifest_digest()
        {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        let tx = self.journal.conn.transaction().map_err(|sqlite| sqlite_failure(locate_error!(storage()), &sqlite))?;
        let changed = tx
            .execute(
                "UPDATE captures SET state=?1 WHERE observation_id=?2 AND state=?3",
                params![
                    journal::encode(&OutboxCaptureState::Evicting)?,
                    capture.identity.observation_id,
                    journal::encode(&OutboxCaptureState::Ready)?
                ],
            )
            .map_err(|sqlite| sqlite_failure(locate_error!(storage()), &sqlite))?;
        if changed != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        tx.execute(
            "UPDATE captures SET archive_range=?1,archive_digest=?2 WHERE observation_id=?3",
            params![manifest.range_id, committed.manifest_digest(), capture.identity.observation_id],
        )
        .map_err(|sqlite| sqlite_failure(locate_error!(storage()), &sqlite))?;
        investigations::retirement::archived(&tx, &capture.identity.observation_id)?;
        tx.commit().map_err(|sqlite| sqlite_failure(locate_error!(storage()), &sqlite))?;
        self.remove_capture(&capture.identity.observation_id)?;
        Ok(true)
    }
    pub(super) fn resume_eviction(&mut self) -> Result<()> {
        let ids = {
            let mut query = self
                .journal
                .conn
                .prepare("SELECT observation_id FROM captures WHERE state=?1 LIMIT 2")
                .map_err(|sqlite| sqlite_failure(locate_error!(storage()), &sqlite))?;
            query
                .query_map([journal::encode(&OutboxCaptureState::Evicting)?], |row| row.get::<_, String>(0))
                .map_err(|sqlite| sqlite_failure(locate_error!(storage()), &sqlite))?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(|sqlite| sqlite_failure(locate_error!(storage()), &sqlite))?
        };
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
            let captures = self.root.join("captures");
            durable_fs::sync_directory(&captures)
                .map_err(|io| io_failure_at(locate_error!(storage()), &io, &captures))?;
        }
        Ok(())
    }
    pub(super) fn remove_capture(&mut self, id: &str) -> Result<()> {
        self.remove_capture_files(id)?;
        let tx = self.journal.conn.transaction().map_err(|sqlite| sqlite_failure(locate_error!(storage()), &sqlite))?;
        super::automatic_synthesis::before_remove(&tx, id)?;
        tx.execute("DELETE FROM range_heads WHERE observation_id=?1", [id])
            .map_err(|sqlite| sqlite_failure(locate_error!(storage()), &sqlite))?;
        tx.execute("DELETE FROM batches WHERE observation_id=?1", [id])
            .map_err(|sqlite| sqlite_failure(locate_error!(storage()), &sqlite))?;
        let changed = tx
            .execute(
                "DELETE FROM captures WHERE observation_id=?1 AND state=?2",
                params![id, journal::encode(&OutboxCaptureState::Evicting)?],
            )
            .map_err(|sqlite| sqlite_failure(locate_error!(storage()), &sqlite))?;
        if changed != 1 {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        investigations::retirement::compact(&tx)?;
        tx.commit().map_err(|sqlite| sqlite_failure(locate_error!(storage()), &sqlite))
    }
}
