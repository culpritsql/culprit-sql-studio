//! The recorded signal and the native question name one receipt. Resolving it
//! locates a candidate only. Admission still authenticates the complete export.
use super::{
    CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, SourceReadFocus, SourceReadQuestion, invalid,
};
use crate::telemetry::{DiagnosticEpisode, DiagnosticSignal};
use culprit_protocol::{ActivityCondition, source_read::FollowupOrigin};

impl DiagnosticEpisode {
    /// A sparse input can omit the selected row. A different ordinal or an unrelated
    /// activity from the same observation cannot replace it.
    pub fn followup_reference(&self, question: SourceReadQuestion) -> Option<&DiagnosticEvidenceRef> {
        self.followup(question).map(|(_, reference)| reference)
    }

    fn followup(&self, question: SourceReadQuestion) -> Option<(FollowupOrigin<'_>, &DiagnosticEvidenceRef)> {
        let origin = match question {
            SourceReadQuestion::Mssql(question) => self.mssql_read_trigger()?.followup(question)?,
            SourceReadQuestion::Postgres(_) => FollowupOrigin::Continuation,
            SourceReadQuestion::Mysql(_) if matches!(self.signal, DiagnosticSignal::LockWait { .. }) => {
                FollowupOrigin::First
            }
            SourceReadQuestion::ReadableSecondaryRecovery
                if matches!(
                    self.signal,
                    DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. }
                ) =>
            {
                FollowupOrigin::First
            }
            _ => return None,
        };
        Some((origin, self.read_progress().followup_receipt(question, origin)?))
    }
}

impl SourceReadFocus {
    pub fn from_followup_input(
        question: SourceReadQuestion,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<Self>> {
        if !episode.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let Some((origin, expected)) = episode.followup(question) else { return Ok(None) };
        if reference != expected {
            return Ok(None);
        }
        let candidate = match (question, origin) {
            (SourceReadQuestion::Mssql(native), FollowupOrigin::Report(_)) => {
                Self::from_current_work(native, episode, source, reference, row)?
            }
            (SourceReadQuestion::Mssql(_), FollowupOrigin::First) => {
                Self::from_output_activity(episode, source, reference, row)?
            }
            (SourceReadQuestion::Mysql(_), FollowupOrigin::First) => {
                Self::from_metadata_lock_activity(episode, source, reference, row)?
            }
            (SourceReadQuestion::Postgres(_), FollowupOrigin::Continuation) => {
                Self::from_transaction_metadata_continuation(episode, source, reference, row)?
            }
            (SourceReadQuestion::ReadableSecondaryRecovery, FollowupOrigin::First) => {
                Self::from_readable_secondary(episode, source, reference, row)?
            }
            _ => return Err(culprit_model::locate_error!(invalid())),
        };
        if candidate.as_ref().is_some_and(|focus| focus.question != question || !focus.is_valid()) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(candidate)
    }
}
