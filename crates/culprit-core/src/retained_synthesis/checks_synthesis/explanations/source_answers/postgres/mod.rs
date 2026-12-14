//! A prior transaction capture supplies counters. Only this read supplies participants.
use super::{AnswerCapture, DiagnosticEpisode, Explanation, IncidentReferences, PostgresAnswer, Result, invalid};
use crate::analysis::transaction_metadata::{SlruOriginal, comparison::endpoints};
use crate::telemetry::{
    NativeDataset, PostgresPrerequisite, SnapshotCaptureHeader, SnapshotDataset, SourceObservation, SourceReadAnswer,
    SourceReadPrerequisite, SourceReadQuestion, SourceReadStageState,
};
use culprit_model::locate_error;
use culprit_postgres_knowledge::transaction_metadata::incident::CounterFollowup;
use culprit_postgres_portable::capture::{PostgresDataset, PostgresQuestion};

impl PostgresAnswer {
    pub(super) fn retained_explanation(
        &self,
        result: &AnswerCapture<'_>,
        originals: &IncidentReferences<'_>,
        episode: &DiagnosticEpisode,
    ) -> Result<Explanation> {
        let Self::TransactionMetadata(answer) = self;
        let selected = answer.observation.as_ref().map(|reference| result.record(reference)).transpose()?.flatten();
        let point = selected
            .map(|record| {
                record
                    .operational()
                    .and_then(|row| row.transaction_metadata_point(result.projection().source()))
                    .ok_or_else(|| locate_error!(invalid()))
            })
            .transpose()?;
        let followup = continuation(originals, episode)?;
        let inputs = slru_inputs(originals)?;
        answer.retained_explanation(point, followup, endpoints(&inputs)?)
    }
}

fn slru_inputs<'a>(originals: &IncidentReferences<'a>) -> Result<Vec<SlruOriginal<'a>>> {
    let mut inputs = Vec::new();
    for original in originals.all().iter().copied().filter(|original| {
        matches!(
            &original.source().observation,
            SourceObservation::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::SourceRead(_)),
                scope: Some(_),
            } if snapshot.dataset == SnapshotDataset::Native(NativeDataset::Postgres(PostgresDataset::TransactionMetadata))
        )
    }) {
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

fn continuation<'a>(originals: &IncidentReferences<'_>, episode: &'a DiagnosticEpisode) -> Result<CounterFollowup<'a>> {
    let question = SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata);
    let Some(stage) = episode.source_reads.latest(question).filter(|stage| {
        matches!(
            stage.focus.prerequisite,
            SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataContinuation { .. })
        )
    }) else {
        return Ok(CounterFollowup::Unplanned);
    };
    let SourceReadStageState::Answered { answer } = &stage.state else { return Ok(CounterFollowup::Pending) };
    let SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(later)) = answer.as_ref() else {
        return Err(locate_error!(invalid()));
    };
    if super::select_originals(originals, &stage.focus, answer)?.is_none() {
        return Ok(CounterFollowup::Pending);
    }
    Ok(CounterFollowup::Recorded(later))
}
