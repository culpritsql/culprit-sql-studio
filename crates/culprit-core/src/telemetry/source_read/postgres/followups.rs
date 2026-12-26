//! When PostgreSQL's question about transaction metadata is due, and what justifies it.
use super::{PostgresPrerequisite, TransactionMetadataContinuation};
use crate::facts::{EngineFact, PostgresFact};
use crate::telemetry::source_read::{
    CollectionDescription, DiagnosticEpisode, DiagnosticEvidenceRef, ExportedRecord, IncidentJournal, Result,
    VerifiedRead, invalid,
};
use crate::telemetry::{
    DiagnosticOriginalRow, PostgresTransactionMetadata, TelemetryRecord, transaction_metadata_fits_source,
};
use culprit_postgres_knowledge::{
    diagnostic_signal::PostgresDiagnosticSignal,
    transaction_metadata::{PostgresAnswer, TransactionMetadataAnswer},
};
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::{
    CollectionTarget, NativeReadContext,
    own_followups::{
        AnswersQuestion, FollowupIncident, FollowupRecord, FreshRead, Nomination, OwnAnswers, OwnFollowups, ShowsSignal,
    },
    own_rows::Lends,
    source_read::FollowupOrigin,
};

fn unanswered_wait(episode: &DiagnosticEpisode) -> Option<&PostgresDiagnosticSignal> {
    if episode.is_unanswered() { episode.own_signal() } else { None }
}

/// The point about a transaction, if the capture that it's from answered the question about it.
fn answering_point(source: &CollectionDescription) -> impl Fn(&PostgresFact) -> Option<&PostgresTransactionMetadata> {
    move |fact| {
        let PostgresFact::PostgresTransactionMetadata(point) = fact else { return None };
        transaction_metadata_fits_source(point, source).then_some(point.as_ref())
    }
}

fn initial_answer<'a>(
    earlier: &[(&'a PostgresPrerequisite, &'a PostgresAnswer)],
) -> Option<(&'a PostgresPrerequisite, &'a TransactionMetadataAnswer)> {
    let (proof, PostgresAnswer::TransactionMetadata(answer)) = earlier.first()?;
    Some((proof, answer))
}

impl OwnFollowups<IncidentJournal> for PostgresFact {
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
        _: &DiagnosticEpisode,
        _: &CollectionDescription,
        _: (&DiagnosticEvidenceRef, &ExportedRecord),
    ) -> Result<Option<Nomination<PostgresPrerequisite>>> {
        Ok(None)
    }

    fn asked(proof: &PostgresPrerequisite) -> PostgresQuestion {
        proof.question()
    }

    fn original_context(_: &PostgresPrerequisite, original: &CollectionDescription) -> Result<NativeReadContext> {
        original.activity_read_context()
    }

    fn matches_original(
        proof: &PostgresPrerequisite,
        (basis, _): (&DiagnosticEvidenceRef, &CollectionTarget),
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> bool {
        record.activity().is_some_and(|original| proof.matches_activity(source, original, basis))
    }

    fn matches_input(
        proof: &PostgresPrerequisite,
        _: (&DiagnosticEvidenceRef, &CollectionDescription, &TelemetryRecord),
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> bool {
        let (Some(continuation), [row]) = (proof.continuation(), rows) else { return false };
        let point = row.record.own_fact().and_then(|fact| fact.lend()).and_then(answering_point(source));
        let read = source.answered_read(PostgresQuestion::TransactionMetadata);
        let Some((point, (context, _))) = point.zip(read) else { return false };
        continuation.matches_original(row.reference, context, point)
            && row.reference.validate_canonical_record(source, row.record).is_ok()
    }

    fn fits_incident(proof: &PostgresPrerequisite, basis: &DiagnosticEvidenceRef, episode: &DiagnosticEpisode) -> bool {
        proof.matches_episode_basis(basis, &episode.first, |request| episode.matches_recorded_request_origin(request))
            && unanswered_wait(episode).is_some_and(|signal| proof.matches_signal(signal))
    }

    fn matches_scope(_: &PostgresPrerequisite, _: &EngineFact) -> bool {
        false
    }

    fn keeps(_: &PostgresPrerequisite, _: &TelemetryRecord) -> bool {
        true
    }
}

impl OwnAnswers<IncidentJournal> for PostgresFact {
    type Answer = PostgresAnswer;

    fn answer(
        question: PostgresQuestion,
        proof: &PostgresPrerequisite,
        read: FreshRead<'_, IncidentJournal>,
    ) -> Result<PostgresAnswer> {
        match question {
            PostgresQuestion::TransactionMetadata => transaction_metadata(read.read, proof).map(Into::into),
        }
    }

    fn answered(answer: &PostgresAnswer) -> PostgresQuestion {
        answer.question()
    }

    fn matches_participant(answer: &PostgresAnswer, proof: &PostgresPrerequisite) -> bool {
        answer.belongs_to(proof)
    }

    fn verify_reopened(
        PostgresAnswer::TransactionMetadata(answer): &PostgresAnswer,
        proof: &PostgresPrerequisite,
        read: VerifiedRead<'_>,
        _: bool,
    ) -> Result<()> {
        let matches = if read.rows.missing_singleton() {
            answer.observation.is_some()
        } else {
            transaction_metadata(read, proof)? == **answer
        };
        matches.then_some(()).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }

    fn continues(
        _: PostgresQuestion,
        earlier: &[(&PostgresPrerequisite, &PostgresAnswer)],
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        (reference, row): (&DiagnosticEvidenceRef, &ExportedRecord),
    ) -> Result<Option<Nomination<PostgresPrerequisite>>> {
        let Some((original, answer)) = initial_answer(earlier) else { return Ok(None) };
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

    fn follows(proof: &PostgresPrerequisite, earlier: &[(&PostgresPrerequisite, &PostgresAnswer)]) -> bool {
        proof.follows_initial(initial_answer(earlier))
    }

    fn is_due(
        proof: &PostgresPrerequisite,
        earlier: &[(&PostgresPrerequisite, &PostgresAnswer)],
        cooldown_seconds: u32,
    ) -> bool {
        proof.due_after(initial_answer(earlier), cooldown_seconds)
    }
}

fn transaction_metadata(read: VerifiedRead<'_>, proof: &PostgresPrerequisite) -> Result<TransactionMetadataAnswer> {
    let (key, _, mechanism) = proof.participant();
    let point = read.optional_fact(answering_point(read.rows.source()))?;
    TransactionMetadataAnswer::from_observation(read.receipts, key, mechanism, point)
}
