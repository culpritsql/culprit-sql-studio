//! When PostgreSQL's question about transaction metadata is due, and what justifies it.
use super::{PostgresPrerequisite, TransactionMetadataContinuation, transaction_metadata_continuation::initial_answer};
use crate::telemetry::source_read::{
    CollectionDescription, DiagnosticEpisode, DiagnosticEvidenceRef, ExportedRecord, IncidentJournal, Result,
    SourceReadStages, answer::SourceReadOriginals,
};
use crate::telemetry::{DiagnosticOriginalRow, DiagnosticSignal, EngineSignal, TelemetryRecord};
use culprit_postgres_knowledge::{
    diagnostic_signal::PostgresDiagnosticSignal, facts::PostgresFact, transaction_metadata::PostgresAnswer,
};
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::{
    CollectionTarget, NativeReadContext,
    own_followups::{FollowupRecord, Nomination, OwnAnswers, OwnFollowups, OwnProof},
    source_read::FollowupOrigin,
};

fn unanswered_wait(episode: &DiagnosticEpisode) -> Option<&PostgresDiagnosticSignal> {
    match (&episode.signal, &episode.report) {
        (DiagnosticSignal::Engine(EngineSignal::Postgres(signal)), None) => Some(signal),
        _ => None,
    }
}

impl OwnFollowups<IncidentJournal> for PostgresFact<(), (), (), (), (), ()> {
    type Proof = PostgresPrerequisite;

    fn awaited(_: &DiagnosticEpisode) -> Option<PostgresQuestion> {
        None
    }

    fn nominate(_: PostgresQuestion, episode: &DiagnosticEpisode) -> Option<PostgresPrerequisite> {
        PostgresPrerequisite::from_signal(unanswered_wait(episode)?)
    }

    fn origin(_: PostgresQuestion, _: &DiagnosticEpisode) -> Option<FollowupOrigin<'_>> {
        Some(FollowupOrigin::Continuation)
    }

    fn from_input(
        _: PostgresQuestion,
        _: FollowupOrigin<'_>,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        (reference, row): (&DiagnosticEvidenceRef, &ExportedRecord),
    ) -> Result<Option<Nomination<PostgresPrerequisite>>> {
        let Some((original, answer)) = initial_answer(&episode.source_reads) else { return Ok(None) };
        if answer.observation.is_none() {
            return Ok(None);
        }
        let request = episode.request_from_activity_export(source, reference, row)?;
        let Some(request) = request.filter(|request| episode.matches_recorded_request_origin(request)) else {
            return Ok(None);
        };
        let continuation = TransactionMetadataContinuation::after(original, answer, request);
        Ok(continuation.map(|continuation| Nomination {
            basis: reference.clone(),
            target: source.target.clone(),
            proof: PostgresPrerequisite::ObservedTransactionMetadataContinuation {
                continuation: Box::new(continuation),
            },
        }))
    }

    fn asked(proof: &PostgresPrerequisite) -> PostgresQuestion {
        proof.question()
    }
}

impl OwnAnswers<IncidentJournal> for PostgresFact<(), (), (), (), (), ()> {
    type Answer = PostgresAnswer;

    fn answer(
        question: PostgresQuestion,
        proof: &PostgresPrerequisite,
        read: SourceReadOriginals<'_>,
    ) -> Result<PostgresAnswer> {
        match question {
            PostgresQuestion::TransactionMetadata => read.response.transaction_metadata(proof).map(Into::into),
        }
    }

    fn answered(answer: &PostgresAnswer) -> PostgresQuestion {
        answer.question()
    }
}

impl OwnProof<IncidentJournal> for PostgresPrerequisite {
    fn original_context(&self, original: &CollectionDescription) -> Result<NativeReadContext> {
        original.activity_read_context()
    }

    fn matches_original(
        &self,
        (basis, _): (&DiagnosticEvidenceRef, &CollectionTarget),
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> bool {
        record.activity().is_some_and(|original| self.matches_activity(source, original, basis))
    }

    fn matches_input(
        &self,
        _: (&DiagnosticEvidenceRef, &CollectionDescription, &TelemetryRecord),
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> bool {
        let (Some(continuation), [row]) = (self.continuation(), rows) else { return false };
        let point = row.record.operational().and_then(|record| record.transaction_metadata_point(source));
        let Some((point, context)) = point.zip(source.source_read_context().ok()) else { return false };
        continuation.matches_original(row.reference, &context, point)
            && row.reference.validate_canonical_record(source, row.record).is_ok()
    }

    fn fits_incident(&self, basis: &DiagnosticEvidenceRef, episode: &DiagnosticEpisode) -> bool {
        self.matches_episode_basis(basis, &episode.first, |request| episode.matches_recorded_request_origin(request))
            && unanswered_wait(episode).is_some_and(|signal| self.matches_signal(signal))
            && self.follows(&episode.source_reads)
    }

    fn follows(&self, stages: &SourceReadStages) -> bool {
        self.follows_initial(initial_answer(stages))
    }

    fn is_due(&self, episode: &DiagnosticEpisode, cooldown_seconds: u32) -> bool {
        self.due_after(initial_answer(&episode.source_reads), cooldown_seconds)
    }

    fn matches_scope(&self, _: &crate::facts::EngineFact) -> bool {
        false
    }

    fn keeps(&self, _: &TelemetryRecord) -> bool {
        true
    }
}
