//! When PostgreSQL's question about transaction metadata is due, what justifies it and what its answer says.
use super::{PostgresAnswer, PostgresPrerequisite, PostgresQuestion};
use crate::{
    diagnostic_signal::PostgresDiagnosticSignal,
    facts::PostgresFact,
    family::activity_point::BackendSample,
    transaction_metadata::{
        PostgresTransactionMetadata, TransactionActor, TransactionMetadataAnswer,
        continuation::TransactionMetadataContinuation,
    },
};
use culprit_model::Result;
use culprit_protocol::{
    CollectionTarget, DiagnosticEvidenceRef, DiagnosticOriginalRow, ExportedRecord,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    own_followups::{
        AnswersQuestion, CauseQuestions, FollowupCause, FollowupHost, FollowupIncident, FollowupRecord, FreshRead,
        Nomination, OwnAnswers, OwnFollowups, ShowsSignal, VerifiedRead,
    },
    own_rows::Lends,
    source_observation::CollectionSource,
    source_read::FollowupOrigin,
};

type Proof<N, L> = PostgresPrerequisite<RequestPoint<N, L>>;

/// The wait that nothing has explained yet.
fn unanswered_wait<Host>(incident: &Host::Incident) -> Option<&PostgresDiagnosticSignal>
where
    Host: FollowupHost<Incident: ShowsSignal<PostgresDiagnosticSignal>>,
{
    if incident.is_unanswered() { incident.own_signal() } else { None }
}

/// Only an observed first point can support a continuation or start its cooldown.
fn initial_observation<'a, Row>(
    earlier: &[(&'a PostgresPrerequisite<Row>, &'a PostgresAnswer)],
) -> Option<(&'a PostgresPrerequisite<Row>, &'a TransactionMetadataAnswer)> {
    let (proof, PostgresAnswer::TransactionMetadata(answer)) = earlier.first()?;
    answer.observation.is_some().then_some((*proof, answer.as_ref()))
}

/// Whether the first request had ended before the read, so that nothing is known yet.
fn came_too_late<Row>(earlier: &[(&PostgresPrerequisite<Row>, &PostgresAnswer)]) -> bool {
    earlier.first().is_some_and(|(_, PostgresAnswer::TransactionMetadata(answer))| answer.came_too_late())
}

impl<Row, Focus, Actor: TransactionActor, Original, Conflicts, Replay>
    PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
{
    /// The point about a transaction, if the capture that it's from answered the question about it.
    pub fn answering_point(
        &self,
        source: &impl AnswersQuestion<PostgresQuestion>,
    ) -> Option<&PostgresTransactionMetadata<Actor>> {
        let Self::PostgresTransactionMetadata(point) = self else { return None };
        point.answers(source).then_some(point.as_ref())
    }
}

impl<Actor: TransactionActor> PostgresTransactionMetadata<Actor> {
    /// Whether this point is what the capture read when it was asked about the transaction.
    pub fn answers(&self, source: &impl AnswersQuestion<PostgresQuestion>) -> bool {
        let read = source.answered_read(PostgresQuestion::TransactionMetadata);
        read.is_some_and(|(execution, state)| self.matches_result(execution, state))
    }
}

impl<Row, Focus, N, L, Original, Conflicts, Replay>
    PostgresFact<Row, Focus, RequestPoint<N, L>, Original, Conflicts, Replay>
where
    N: RequestSession + Lends<BackendSample>,
    L: ActivityLock,
    Self: 'static,
{
    fn answer_about_transaction<Host>(
        read: VerifiedRead<'_, Host>,
        proof: &Proof<N, L>,
    ) -> Result<TransactionMetadataAnswer>
    where
        Host: FollowupHost<Fact: Lends<Self>, Capture: AnswersQuestion<PostgresQuestion>>,
    {
        let (key, _, mechanism) = proof.participant();
        let source = read.rows.source();
        let point = read.optional_fact::<Self, _>(|fact| fact.answering_point(source))?;
        TransactionMetadataAnswer::from_observation(read.receipts, key, mechanism, point)
    }
}

impl<Host, Row, Focus, N, L, Original, Conflicts, Replay> OwnFollowups<Host>
    for PostgresFact<Row, Focus, RequestPoint<N, L>, Original, Conflicts, Replay>
where
    Host: FollowupHost<
            Activity = RequestPoint<N, L>,
            Fact: Lends<Self>,
            Capture: AnswersQuestion<PostgresQuestion>,
            Incident: ShowsSignal<PostgresDiagnosticSignal>,
        >,
    N: RequestSession + Lends<BackendSample>,
    L: ActivityLock,
    RequestPoint<N, L>: Clone + PartialEq,
    Self: 'static,
{
    type Proof = Proof<N, L>;

    /// Its one question is about a wait that only PostgreSQL has.
    fn questions_about(cause: &FollowupCause<'_>) -> CauseQuestions<PostgresQuestion> {
        match cause {
            FollowupCause::LockWait(_)
            | FollowupCause::ClientOutput { .. }
            | FollowupCause::CurrentWork(_)
            | FollowupCause::UnseenWork(_)
            | FollowupCause::StatementHour { .. } => CauseQuestions::NoQuestion,
        }
    }

    fn nominate(_: PostgresQuestion, incident: &Host::Incident) -> Option<Self::Proof> {
        PostgresPrerequisite::from_signal(unanswered_wait::<Host>(incident)?)
    }

    fn origin(_: PostgresQuestion, _: &Host::Incident) -> Option<FollowupOrigin<'_>> {
        Some(FollowupOrigin::Continuation)
    }

    fn from_input(
        _: PostgresQuestion,
        _: FollowupOrigin<'_>,
        _: &Host::Incident,
        _: &Host::Capture,
        _: (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Self::Proof>>> {
        Ok(None)
    }

    fn from_asked(
        _: PostgresQuestion,
        _: &Host::Incident,
        _: &ActivityRequestFocus<Host::Activity>,
    ) -> Result<Option<Nomination<Self::Proof>>> {
        Ok(None)
    }

    fn asked(proof: &Self::Proof) -> PostgresQuestion {
        proof.question()
    }

    fn matches_original(
        proof: &Self::Proof,
        (basis, _): (&DiagnosticEvidenceRef, &CollectionTarget),
        source: &Host::Capture,
        record: &Host::Record,
    ) -> bool {
        record.activity().is_some_and(|original| proof.matches_activity(source, original, basis))
    }

    fn matches_input(
        proof: &Self::Proof,
        _: (&DiagnosticEvidenceRef, &Host::Capture, &Host::Record),
        source: &Host::Capture,
        rows: &[DiagnosticOriginalRow<'_, Host::Record>],
    ) -> bool {
        let [row] = rows else { return false };
        <Self as OwnFollowups<Host>>::nominated_by(proof, source, row)
    }

    fn nominated_by(
        proof: &Self::Proof,
        source: &Host::Capture,
        row: &DiagnosticOriginalRow<'_, Host::Record>,
    ) -> bool {
        let Some(continuation) = proof.continuation() else { return false };
        let own: Option<&Self> = row.record.own_fact().and_then(|fact| fact.lend());
        let read = source.answered_read(PostgresQuestion::TransactionMetadata);
        let point = own.and_then(|fact| fact.answering_point(source));
        let Some((point, (context, _))) = point.zip(read) else { return false };
        continuation.nominated_by(row.reference, context, point, |receipt| {
            receipt.validate_canonical_record(source, row.record)
        })
    }

    fn fits_incident(proof: &Self::Proof, basis: &DiagnosticEvidenceRef, incident: &Host::Incident) -> bool {
        proof.fits_incident(basis, incident.first(), unanswered_wait::<Host>(incident), |request| {
            incident.is_about(request)
        })
    }

    fn matches_scope(_: &Self::Proof, _: &Host::Fact) -> bool {
        false
    }

    fn keeps(_: &Self::Proof, _: &Host::Record) -> bool {
        true
    }
}

impl<Host, Row, Focus, N, L, Original, Conflicts, Replay> OwnAnswers<Host>
    for PostgresFact<Row, Focus, RequestPoint<N, L>, Original, Conflicts, Replay>
where
    Host: FollowupHost<
            Activity = RequestPoint<N, L>,
            Fact: Lends<Self>,
            Capture: AnswersQuestion<PostgresQuestion>,
            Incident: ShowsSignal<PostgresDiagnosticSignal>,
        >,
    N: RequestSession + Lends<BackendSample>,
    L: ActivityLock,
    RequestPoint<N, L>: Clone + PartialEq,
    Self: 'static,
{
    type Answer = PostgresAnswer;

    fn answer(question: PostgresQuestion, proof: &Self::Proof, read: FreshRead<'_, Host>) -> Result<PostgresAnswer> {
        match question {
            PostgresQuestion::TransactionMetadata => {
                Self::answer_about_transaction(read.read, proof).map(PostgresAnswer::from)
            }
        }
    }

    fn answered(answer: &PostgresAnswer) -> PostgresQuestion {
        answer.question()
    }

    fn matches_participant(answer: &PostgresAnswer, proof: &Self::Proof) -> bool {
        answer.belongs_to(proof)
    }

    fn verify_reopened(
        PostgresAnswer::TransactionMetadata(answer): &PostgresAnswer,
        proof: &Self::Proof,
        read: VerifiedRead<'_, Host>,
        _: bool,
    ) -> Result<()> {
        let replayed =
            if read.rows.missing_singleton() { None } else { Some(Self::answer_about_transaction(read, proof)?) };
        answer.verify_reopened(replayed)
    }

    fn continues(
        _: PostgresQuestion,
        earlier: &[(&Self::Proof, &PostgresAnswer)],
        incident: &Host::Incident,
        source: &Host::Capture,
        (reference, row): (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Self::Proof>>> {
        let Some(request) = incident.request_in(source, (reference, row))? else { return Ok(None) };
        let proof = match initial_observation(earlier) {
            Some((original, answer)) if incident.is_about(&request) => {
                TransactionMetadataContinuation::after(original, answer, request).map(|continuation| {
                    let continuation = Box::new(continuation);
                    PostgresPrerequisite::ObservedTransactionMetadataContinuation { continuation }
                })
            }
            Some(_) => None,
            None if came_too_late(earlier) => unanswered_wait::<Host>(incident)
                .and_then(|signal| PostgresPrerequisite::next_after(signal, &request.original)),
            None => None,
        };
        let target = source.target_partition().0.clone();
        Ok(proof.map(|proof| Nomination { basis: reference.clone(), target, proof }))
    }

    fn follows(proof: &Self::Proof, earlier: &[(&Self::Proof, &PostgresAnswer)]) -> bool {
        proof.follows_initial(initial_observation(earlier))
    }

    fn is_due(proof: &Self::Proof, earlier: &[(&Self::Proof, &PostgresAnswer)], cooldown_seconds: u32) -> bool {
        proof.due_after(initial_observation(earlier), cooldown_seconds)
    }

    fn input_from<'a>(_: &Self::Proof, _: &'a PostgresAnswer) -> Option<&'a DiagnosticEvidenceRef> {
        None
    }
}

#[cfg(test)]
mod tests;
