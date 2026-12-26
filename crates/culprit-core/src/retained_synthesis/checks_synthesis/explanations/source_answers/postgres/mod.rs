//! A prior transaction capture supplies counters. Only this read supplies participants.
use super::{AnswerCapture, Explanation, IncidentJournal, Result, invalid};
use crate::analysis::transaction_metadata::{SlruOriginal, comparison::endpoints};
use crate::facts::PostgresFact;
use crate::telemetry::PostgresPrerequisite;
use culprit_model::locate_error;
use culprit_postgres_knowledge::transaction_metadata::{PostgresAnswer, incident::CounterFollowup};
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::own_explanations::{AskedQuestion, ExplainsAnswers, Reopened};

impl ExplainsAnswers<IncidentJournal> for PostgresFact {
    fn explain(
        PostgresAnswer::TransactionMetadata(answer): &PostgresAnswer,
        reopened: &Reopened<'_, IncidentJournal, PostgresPrerequisite, PostgresAnswer>,
    ) -> Result<Explanation> {
        let read = reopened.read;
        let selected = answer.observation.as_ref().map(|reference| read.record(reference)).transpose()?.flatten();
        let point = selected
            .map(|record| {
                record
                    .operational()
                    .and_then(|row| row.transaction_metadata_point(read.projection().source()))
                    .ok_or_else(|| locate_error!(invalid()))
            })
            .transpose()?;
        let inputs = slru_inputs(reopened.captures_for(PostgresQuestion::TransactionMetadata))?;
        answer.retained_explanation(point, continuation(&reopened.questions), endpoints(&inputs)?)
    }
}

fn slru_inputs<'r>(captures: impl Iterator<Item = AnswerCapture<'r>>) -> Result<Vec<SlruOriginal<'r>>> {
    let mut inputs = Vec::new();
    for original in captures.map(AnswerCapture::projection) {
        for (position, row) in original.records().iter().enumerate() {
            inputs.push(SlruOriginal {
                source: original.source(),
                reference: original.reference(position)?,
                record: &row.row().record,
                read_complete: original.is_read_complete(),
            });
        }
    }
    Ok(inputs)
}

/// Whether the question was asked a second time, and what that said.
fn continuation<'r>(questions: &[AskedQuestion<'r, PostgresPrerequisite, PostgresAnswer>]) -> CounterFollowup<'r> {
    match questions.last() {
        Some((proof, later)) if proof.continuation().is_some() => match later {
            Some(PostgresAnswer::TransactionMetadata(later)) => CounterFollowup::Recorded(later),
            None => CounterFollowup::Pending,
        },
        _ => CounterFollowup::Unplanned,
    }
}
