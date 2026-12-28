//! What the archive gives back while the databases are read.
use super::*;
use crate::collector::outbox::Outbox;
use culprit_collector_host::outbox::room::Space;
use culprit_evidence::delivery::heads::DiagnosticHead;
use culprit_model::CaptureRevision;

impl Outbox {
    /// Whether nothing of this input has to come back from the archive.
    pub(crate) async fn holds_diagnostic_input(&self, reference: &DiagnosticCaptureRef) -> Result<bool> {
        self.files
            .run(|| {
                let reference = reference.clone();
                move |files| files.holds_diagnostic_input(&reference)
            })
            .await
    }

    /// Whether the last diagnosis of this database is here, or a later one.
    pub(crate) async fn holds_diagnosis(&self, head: &DiagnosticHead) -> Result<bool> {
        self.files
            .run(|| {
                let head = head.clone();
                move |files| files.holds_diagnosis(&head)
            })
            .await
    }

    /// Whether the archive still has something for this queue. The reads needn't wait for it, and leave the room that it
    /// needs.
    pub(crate) async fn restores(&self, restoring: bool) -> Result<()> {
        let change = move |files: &mut Files| {
            files.restores(restoring);
            Ok(())
        };
        self.files.run(|| change).await
    }
}

impl CaptureStore {
    /// Whether nothing of this input has to come back from the archive: it is done, or its rows are still here. A
    /// damaged original doesn't count, because the archive's copy can take its place.
    fn holds_diagnostic_input(&mut self, reference: &DiagnosticCaptureRef) -> Result<bool> {
        let id = &reference.capture.observation_id;
        Ok(match self.diagnostic_input_state(reference, DIAGNOSTIC_CONTROLLER_VERSION)? {
            DiagnosticInputState::Missing | DiagnosticInputState::EvidenceOnly => false,
            DiagnosticInputState::Consumed => true,
            DiagnosticInputState::Pending => {
                self.journal.with_conn(|conn| stored::is_restored(conn, id))?
                    || self.validated(id).is_ok_and(|held| held.manifest_sha == reference.manifest_sha256)
            }
        })
    }

    /// Whether the archive has nothing newer of this database. Another diagnosis of the same rank is for
    /// `restore_diagnostic_checkpoint` to refuse.
    fn holds_diagnosis(&self, head: &DiagnosticHead) -> Result<bool> {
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
    fn restores(&mut self, restoring: bool) {
        self.lifecycle.restores(restoring);
        let largest = Space { captures: 0, bytes: MAX_RESTORED_INPUT_BYTES as u64 };
        self.kept.returning = restoring.then_some(largest);
    }
}
