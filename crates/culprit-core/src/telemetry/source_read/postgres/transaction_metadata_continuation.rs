//! One independently adverse later original can owe one second metadata point, never an unbounded sampler.
use super::{
    CollectionDescription, DiagnosticEpisode, DiagnosticEvidenceRef, ExportedRecord, PostgresAnswer,
    PostgresPrerequisite, Result, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion,
    TransactionMetadataContinuation,
};
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    SourceReadAnswer, SourceReadExecutionScope, SourceReadStageState, SourceReadStages, TelemetryRecord,
    transaction_metadata_fits_source,
};
use culprit_model::{ActivityKey, NativeIdentity};
use culprit_postgres_knowledge::transaction_metadata::{TransactionMetadataAnswer, TransactionMetadataWait};
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::DiagnosticLifecycle;

impl DiagnosticEpisode {
    pub(in crate::telemetry::source_read) fn matches_postgres_prerequisite(
        &self,
        proof: &PostgresPrerequisite,
    ) -> bool {
        self.postgres_wait().is_some_and(|signal| proof.matches_signal(signal))
            && SourceReadFocus::follows_initial_metadata(proof, &self.source_reads)
    }
}

impl SourceReadFocus {
    pub(in crate::telemetry::source_read) fn follows_initial_metadata(
        proof: &PostgresPrerequisite,
        stages: &SourceReadStages,
    ) -> bool {
        proof.continuation().is_none_or(|continuation| {
            initial_answer(stages).is_some_and(|(original, answer)| continuation.follows(original, answer))
        })
    }

    pub(in crate::telemetry::source_read) fn matches_metadata_input<'a>(
        &self,
        continuation: &TransactionMetadataContinuation,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &CollectionDescription,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
    ) -> bool {
        let TelemetryRecord::Activity(actor) = &original.record else {
            return false;
        };
        let mut rows = rows.into_iter();
        let Some((reference, row)) = rows.next() else {
            return false;
        };
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
            crate::facts::PostgresFact::PostgresTransactionMetadata(point),
        )) = &row.body
        else {
            return false;
        };
        let Ok(context) = SourceReadExecutionScope::context_from_source(source) else {
            return false;
        };
        rows.next().is_none()
            && continuation.request.matches_parent(original_source, actor, &self.basis)
            && continuation.matches_original(reference, &context, point)
            && reference.validate_canonical_record(source, &TelemetryRecord::Operational(row.clone())).is_ok()
            && transaction_metadata_fits_source(point, source)
    }
}
impl SourceReadFocus {
    /// Both observations delegate to the same participant grammar and native reader.
    pub fn transaction_metadata_participant(&self) -> Option<(&ActivityKey, &NativeIdentity, TransactionMetadataWait)> {
        let SourceReadPrerequisite::Postgres(proof) = &self.prerequisite else { return None };
        (self.question == SourceReadQuestion::Postgres(proof.question())).then(|| proof.participant())
    }

    pub(in crate::telemetry::source_read) fn from_transaction_metadata_continuation(
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<Self>> {
        if !episode.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if episode.lifecycle != DiagnosticLifecycle::Active
            || episode
                .source_reads
                .iter()
                .filter(|stage| {
                    stage.focus.question == SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata)
                })
                .count()
                != 1
        {
            return Ok(None);
        }
        let Some((original, answer)) = initial_answer(&episode.source_reads) else {
            return Ok(None);
        };
        if answer.observation.is_none() {
            return Ok(None);
        }
        let TelemetryRecord::Activity(actor) = &row.record else {
            return Ok(None);
        };
        if reference != &episode.latest {
            return Ok(None);
        }
        let Some(request) = episode.original_request_focus(source, actor, reference)? else {
            return Ok(None);
        };
        if !episode.matches_recorded_request_origin(&request) {
            return Ok(None);
        }
        let Some(continuation) = TransactionMetadataContinuation::after(original, answer, request) else {
            return Ok(None);
        };
        let focus = Self {
            basis: Box::new(reference.clone()),
            target: source.target.clone(),
            question: SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
            prerequisite: SourceReadPrerequisite::Postgres(
                PostgresPrerequisite::ObservedTransactionMetadataContinuation { continuation: Box::new(continuation) },
            ),
        };
        if !focus.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(Some(focus))
    }
}

fn initial_answer(stages: &SourceReadStages) -> Option<(&PostgresPrerequisite, &TransactionMetadataAnswer)> {
    let stage = stages.get(SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata))?;
    let SourceReadPrerequisite::Postgres(proof) = &stage.focus.prerequisite else { return None };
    let SourceReadStageState::Answered { answer } = &stage.state else { return None };
    let SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(first)) = answer.as_ref() else {
        return None;
    };
    Some((proof, first))
}

impl SourceReadFocus {
    pub fn continuation_due(&self, episode: &DiagnosticEpisode, cooldown_seconds: u32) -> bool {
        match &self.prerequisite {
            SourceReadPrerequisite::Postgres(proof) => proof.continuation().is_none_or(|continuation| {
                initial_answer(&episode.source_reads)
                    .is_some_and(|(original, answer)| continuation.due(original, answer, cooldown_seconds))
            }),
            _ => true,
        }
    }
}
