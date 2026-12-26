//! Project report inputs out of the concrete saved evidence union.

use super::{EngineFact, ask};
use crate::{CommitPipelineFact, Observation};
use culprit_check_kit::{
    own_cleanup::{CleanupFinding, OwnCleanup},
    own_commits::{CommitRow, CommitWords, OwnCommits},
    own_health::OwnHealth,
};
use culprit_model::{
    Error, Result, SourceOutcome, cleanup_report::CleanupReference, locate_error, t, time::ResetMarker,
};
use culprit_protocol::{own_rows::Lends, reports::commit_pipeline::CommitPipelineOriginal};

impl EngineFact {
    /// What the fact says about the health of its server, in the words of its engine. `None` if it's about something else.
    pub fn health_text(&self) -> Option<String> {
        ask!(health, self, |own| own.health_text(), None)
    }

    /// The row of the report on commits that this fact is, if its engine puts it there.
    pub(crate) fn commit_observation(&self, original: CommitPipelineOriginal) -> Option<CommitPipelineFact> {
        ask!(
            commits,
            self,
            |own| Some(match own.commit_row()? {
                CommitRow::FileIo(point) => CommitPipelineFact::FileIo { original, point: Box::new(point.clone()) },
                CommitRow::Own(row) => CommitPipelineFact::Engine { original, fact: row.into_owned().into() },
            }),
            None
        )
    }

    /// Since when the server counts the reads and writes of a file with the log in it.
    pub(crate) fn log_file_reset(&self) -> Option<&ResetMarker> {
        ask!(
            commits,
            self,
            |own| match own.commit_row()? {
                CommitRow::FileIo(file) => Some(&file.reset),
                CommitRow::Own(_) => None,
            },
            None
        )
    }

    /// What a row of that report says that only its engine can explain.
    pub(crate) fn commit_words(&self) -> Option<CommitWords> {
        ask!(commits, self, |own| own.commit_words(), None)
    }
}

impl Observation {
    /// What this row says about cleanup, if its engine puts it into that report.
    pub(crate) fn cleanup_finding(&self) -> Option<CleanupFinding> {
        ask!(cleanup, self.body.engine_fact()?, |fact| fact.cleanup_finding(&self.source), None)
    }

    /// Whether the report on cleanup also explains an incident that rests on this row.
    pub(crate) fn has_a_cleanup_incident(&self) -> bool {
        let Some(fact) = self.body.engine_fact() else { return false };
        ask!(cleanup, fact, |fact| fact.explains_an_incident(), false)
    }

    pub(crate) fn cleanup_reference(&self) -> CleanupReference {
        CleanupReference { source: self.source.to_string(), observation_key: self.key.clone(), identity: None }
    }

    pub(crate) fn request_work_entry(
        &self,
        context: &culprit_protocol::NativeReadContext,
    ) -> Result<culprit_protocol::reports::current_request_work_report::CurrentRequestWorkEntry> {
        let invalid = || locate_error!(Error::invalid(t!("view.current_request_work.invalid")));
        if !self.is_valid() {
            return Err(invalid());
        }
        // Preserve the key verified against the native point by is_valid.
        self.body.engine_fact().ok_or_else(invalid)?.request_work_entry(context, &self.key)
    }

    pub(crate) fn maintenance_progress_entry(
        &self,
        limitations: &mut Vec<String>,
    ) -> Result<crate::MaintenanceProgressEntry> {
        let invalid = || locate_error!(Error::invalid(t!("view.maintenance_progress.invalid")));
        if !self.is_valid() {
            return Err(invalid());
        }
        self.body.engine_fact().ok_or_else(invalid)?.maintenance_progress_entry(limitations)
    }
}
