//! Bind the operational row to its original recovery focus before interpreting the reader.
use super::{Explanation, IncidentJournal, Result, invalid};
use culprit_checks::views::secondary_recovery::{self, Reader};
use culprit_model::locate_error;
use culprit_protocol::{
    own_explanations::{ExplainsAnswers, Reopened},
    secondary_recovery::SecondaryRecovery,
};

impl ExplainsAnswers<IncidentJournal> for SecondaryRecovery {
    fn explain(
        answer: &Self::Answer,
        reopened: &Reopened<'_, IncidentJournal, Self::Proof, Self::Answer>,
    ) -> Result<Explanation> {
        let (point, reader) = if let Some(reference) = &answer.observation
            && let Some(record) = reopened.read.record(reference)?
        {
            let point = record.operational().ok_or_else(|| locate_error!(invalid()))?;
            let window = point
                .body
                .engine_fact()
                .and_then(|fact| fact.recovery_reader(reopened.read.projection().source()))
                .ok_or_else(|| locate_error!(invalid()))?;
            (Some(point), Some(Reader { observation: reference, window }))
        } else {
            (None, None)
        };
        let report = crate::analysis::readable_secondary_recovery::explain(answer, point)?;
        secondary_recovery::incident(report, reader)
    }
}
