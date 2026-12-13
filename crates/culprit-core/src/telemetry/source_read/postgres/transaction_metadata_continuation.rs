//! One independently adverse later original can owe one second metadata point, never an unbounded sampler.
use super::{
    CollectionDescription, DiagnosticEpisode, DiagnosticEvidenceRef, DiagnosticSignal, ExportedRecord, PostgresAnswer,
    PostgresPrerequisite, Result, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion,
};
use crate::telemetry::PostgresDiagnosticSignal;
use crate::telemetry::source_read::{ObservationOrdinal, invalid};
use crate::telemetry::{
    ActivityRequestFocus, SourceReadAnswer, SourceReadExecutionScope, SourceReadStageState, SourceReadStages,
    TelemetryRecord, transaction_metadata_fits_source,
};
use culprit_model::{ActivityKey, NativeIdentity};
use culprit_postgres_knowledge::transaction_metadata::{
    TransactionMetadataAnswer, TransactionMetadataWait, continuation::Continuation,
};
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::DiagnosticLifecycle;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct TransactionMetadataContinuation {
    /// Exact first selected native point. Its body is authenticated separately before a new native admission.
    pub previous: DiagnosticEvidenceRef,
    pub request: Box<ActivityRequestFocus>,
    pub mechanism: TransactionMetadataWait,
}
impl TransactionMetadataContinuation {
    fn admission(&self) -> Option<Continuation<'_>> {
        if !self.request.is_valid() {
            return None;
        }
        Continuation::from_wait(
            &self.previous,
            &self.request.parent,
            self.request.request_origin(),
            self.request.original.wait.as_ref().and_then(|wait| wait.class),
            self.mechanism,
        )
    }

    pub fn is_valid(&self) -> bool {
        self.admission().is_some()
    }

    pub(in crate::telemetry::source_read) fn follows_first(&self, stages: &SourceReadStages) -> bool {
        let Some(first) = initial_answer(stages) else {
            return false;
        };
        self.admission().is_some_and(|admission| admission.follows(first))
    }
    pub(in crate::telemetry::source_read) fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        episode.matches_recorded_request_origin(&self.request)
            && matches!(&episode.signal, DiagnosticSignal::Postgres(PostgresDiagnosticSignal::TransactionMetadataWait { key, statement_identity: Some(statement), mechanism })
                if key == &self.request.original.key && statement == &self.request.statement_identity && *mechanism == self.mechanism)
            && self.follows_first(&episode.source_reads)
    }
    pub(in crate::telemetry::source_read) fn matches_input<'a>(
        &self,
        focus: &SourceReadFocus,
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
        let Some(admission) = self.admission() else {
            return false;
        };
        rows.next().is_none()
            && self.request.parent == *focus.basis
            && self.request.matches_parent(original_source, actor, &focus.basis)
            && admission.matches_original(reference, &context, point)
            && reference.validate_canonical_record(source, &TelemetryRecord::Operational(row.clone())).is_ok()
            && transaction_metadata_fits_source(point, source)
    }
}
impl SourceReadFocus {
    /// Both observations delegate to the same participant grammar and native reader.
    pub fn transaction_metadata_participant(&self) -> Option<(&ActivityKey, &NativeIdentity, TransactionMetadataWait)> {
        if self.question != SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata) {
            return None;
        }
        match &self.prerequisite {
            SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataWait {
                key,
                statement_identity,
                mechanism,
            }) => Some((key, statement_identity, *mechanism)),
            SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataContinuation {
                continuation,
            }) => Some((
                &continuation.request.original.key,
                &continuation.request.statement_identity,
                continuation.mechanism,
            )),
            _ => None,
        }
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
        let Some(answer) = initial_answer(&episode.source_reads) else {
            return Ok(None);
        };
        let Some(previous) = &answer.observation else {
            return Ok(None);
        };
        let TelemetryRecord::Activity(actor) = &row.record else {
            return Ok(None);
        };
        if reference != &episode.latest {
            return Ok(None);
        }
        let Some(request) = episode.original_request_focus(source, actor, reference)? else {
            return Ok(None);
        };
        let continuation = TransactionMetadataContinuation {
            previous: previous.clone(),
            request: Box::new(request),
            mechanism: answer.mechanism,
        };
        if !continuation.matches_episode(episode) {
            return Ok(None);
        }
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

fn initial_answer(stages: &SourceReadStages) -> Option<&TransactionMetadataAnswer> {
    let stage = stages.get(SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata))?;
    if stage.focus.observation_ordinal() != ObservationOrdinal::Initial {
        return None;
    }
    let SourceReadStageState::Answered { answer } = &stage.state else { return None };
    let SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(first)) = answer.as_ref() else {
        return None;
    };
    Some(first)
}

impl SourceReadFocus {
    pub fn continuation_due(&self, episode: &DiagnosticEpisode, cooldown_seconds: u32) -> bool {
        match &self.prerequisite {
            SourceReadPrerequisite::Postgres(proof) => proof.continuation().is_none_or(|continuation| {
                let Some(first) = initial_answer(&episode.source_reads) else {
                    return false;
                };
                continuation.admission().is_some_and(|admission| admission.due(first, cooldown_seconds))
            }),
            _ => true,
        }
    }
}
