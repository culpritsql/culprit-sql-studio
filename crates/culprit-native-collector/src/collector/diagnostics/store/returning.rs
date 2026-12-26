//! What the archive gives back while the databases are read.
use super::*;
use culprit_collector_host::outbox::room::Space;
use culprit_evidence::delivery::heads::DiagnosticHead;
use culprit_model::CaptureRevision;

impl CaptureStore {
    /// Whether the archive has nothing newer of this database. Another diagnosis of the same rank is for
    /// `restore_diagnostic_checkpoint` to refuse.
    pub(super) fn holds_diagnosis(&self, head: &DiagnosticHead) -> Result<bool> {
        let key = &head.controller_key;
        let saved = self.journal.with_conn(|conn| stored::saved_checkpoint::<DiagnosticEpisode>(conn, key))?;
        let Some((held, _)) = saved else { return Ok(false) };
        if held == head.capture {
            return Ok(true);
        }
        let [held, archived] = [&held, &head.capture].map(|diagnosis| diagnosis.capture.revision.as_ref());
        let outbox = |revision: Option<&CaptureRevision>| revision.map(|revision| revision.outbox_id.clone());
        Ok(outbox(held) == outbox(archived) && stored::place(held)? > stored::place(archived)?)
    }

    /// See `Outbox::restores`.
    pub(in crate::collector) fn restores(&mut self, restoring: bool) {
        self.lifecycle.restores(restoring);
        let largest = Space { captures: 0, bytes: MAX_RESTORED_INPUT_BYTES as u64 };
        self.kept.returning = restoring.then_some(largest);
    }
}
