//! When PostgreSQL's question about transaction metadata is due, what justifies it and what its answer says.
use super::{PostgresAnswer, PostgresPrerequisite, PostgresQuestion};
use crate::{
    diagnostic_incident::PostgresDiagnosticIncident,
    diagnostic_signal::PostgresDiagnosticSignal,
    facts::PostgresFact,
    family::activity_point::BackendSample,
    replication_errors::{PostgresErrorInterval, PostgresReplicationError},
    subscription_writers::{StoppedSubscription, SubscriptionWritersAnswer},
    transaction_metadata::{
        PostgresTransactionMetadata, TransactionActor, TransactionMetadataAnswer,
        continuation::TransactionMetadataContinuation,
    },
};
use culprit_model::{Result, locate_error, native_counters::NativeCounterSet};
use culprit_protocol::{
    CollectionStop, CollectionTarget, DiagnosticEvidenceRef, DiagnosticOriginalRow, ExportedRecord,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    own_cached_statements::StatementRow,
    own_followups::{
        AnswersQuestion, CauseQuestions, FollowupCause, FollowupHost, FollowupIncident, FollowupRecord, FreshRead,
        Nomination, OwnAnswers, OwnFollowups, ShowsIncident, ShowsSignal, VerifiedRead, says_the_same,
    },
    own_rows::{Lends, SharedBody, StoredRow},
    source_observation::CollectionSource,
    source_read::FollowupOrigin,
};

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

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
    let (proof, PostgresAnswer::TransactionMetadata(answer)) = earlier.first()? else { return None };
    answer.observation.is_some().then_some((*proof, answer.as_ref()))
}

/// Whether the first request had ended before the read, so that nothing is known yet.
fn came_too_late<Row>(earlier: &[(&PostgresPrerequisite<Row>, &PostgresAnswer)]) -> bool {
    earlier.first().is_some_and(
        |(_, answer)| matches!(answer, PostgresAnswer::TransactionMetadata(answer) if answer.came_too_late()),
    )
}

/// What a subscription counted, if this incident is about one.
fn counted_errors<Host>(incident: &Host::Incident) -> Option<&PostgresErrorInterval>
where
    Host: FollowupHost<Incident: ShowsIncident<PostgresDiagnosticIncident>>,
{
    match incident.own_incident()? {
        PostgresDiagnosticIncident::PostgresReplicationErrors { interval } => Some(interval),
        _ => None,
    }
}

/// The subscription of the row that opened the incident, and what was in its way.
fn stopped_subscription<Host>(incident: &Host::Incident, record: &Host::Record) -> Option<StoppedSubscription>
where
    Host: FollowupHost<Record: StatementRow<Row: StoredRow>, Incident: ShowsIncident<PostgresDiagnosticIncident>>,
{
    let id = subscription_id::<Host>(record)?;
    StoppedSubscription::of(counted_errors::<Host>(incident)?, id)
}

fn subscription_id<Host>(record: &Host::Record) -> Option<&str>
where
    Host: FollowupHost<Record: StatementRow<Row: StoredRow>>,
{
    let row = record.measured()?;
    let SharedBody::Counters(counted) = row.shared_body()? else { return None };
    StoppedSubscription::id_in(row.sample().source.as_str(), counted)
}

impl StoppedSubscription {
    /// The subscription that a row of the server's error counters is about.
    fn id_in<'a>(source: &str, counted: &'a NativeCounterSet) -> Option<&'a str> {
        let is_subscription = source == PostgresReplicationError::Apply.native_source();
        counted.identity.qualifiers.get("subid").filter(|_| is_subscription).map(String::as_str)
    }

    /// Whether a row with this ID, which was read in this database, is about it.
    fn is_the_one(&self, id: Option<&str>, read_in: &CollectionTarget, target: &CollectionTarget) -> bool {
        read_in == target && id == Some(self.id.as_str())
    }

    /// Whether an incident with these errors began with this row and is about it.
    fn opens(
        &self,
        counted: Option<&PostgresErrorInterval>,
        basis: &DiagnosticEvidenceRef,
        first: &DiagnosticEvidenceRef,
    ) -> bool {
        basis == first && counted.and_then(|counted| Self::of(counted, &self.id)).as_ref() == Some(self)
    }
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
        let (key, _, mechanism) = proof.participant().ok_or_else(|| locate_error!(invalid()))?;
        let source = read.rows.source();
        let point = read.optional_fact::<Self, _>(|fact| fact.answering_point(source))?;
        TransactionMetadataAnswer::from_observation(read.receipts, key, mechanism, point)
    }

    fn answer_about_subscription<Host>(read: VerifiedRead<'_, Host>) -> Result<SubscriptionWritersAnswer>
    where
        Host: FollowupHost<Fact: Lends<Self>>,
    {
        let row = read.single_fact::<Self, _>(Self::subscription_writers)?;
        SubscriptionWritersAnswer::from_row(read.receipts, row)
    }
}

impl<Host, Row, Focus, N, L, Original, Conflicts, Replay> OwnFollowups<Host>
    for PostgresFact<Row, Focus, RequestPoint<N, L>, Original, Conflicts, Replay>
where
    Host: FollowupHost<
            Activity = RequestPoint<N, L>,
            Fact: Lends<Self>,
            Capture: AnswersQuestion<PostgresQuestion>,
            Record: StatementRow<Row: StoredRow>,
            Incident: ShowsSignal<PostgresDiagnosticSignal> + ShowsIncident<PostgresDiagnosticIncident>,
        >,
    N: RequestSession + Lends<BackendSample>,
    L: ActivityLock,
    RequestPoint<N, L>: Clone + PartialEq,
    Self: 'static,
{
    type Proof = Proof<N, L>;

    /// Its questions are about a wait and a trouble of a subscription that only PostgreSQL has.
    fn questions_about(cause: &FollowupCause<'_>) -> CauseQuestions<PostgresQuestion> {
        match cause {
            FollowupCause::LockWait(_)
            | FollowupCause::ClientOutput { .. }
            | FollowupCause::CurrentWork(_)
            | FollowupCause::UnseenWork(_)
            | FollowupCause::StatementHour { .. } => CauseQuestions::NoQuestion,
        }
    }

    /// The incident about a subscription has its name. Only the row has its ID.
    fn nominate(question: PostgresQuestion, incident: &Host::Incident) -> Option<Self::Proof> {
        match question {
            PostgresQuestion::TransactionMetadata => {
                PostgresPrerequisite::from_signal(unanswered_wait::<Host>(incident)?)
            }
            PostgresQuestion::SubscriptionWriters => None,
        }
    }

    fn origin(question: PostgresQuestion, incident: &Host::Incident) -> Option<FollowupOrigin<'_>> {
        match question {
            PostgresQuestion::TransactionMetadata => Some(FollowupOrigin::Continuation),
            PostgresQuestion::SubscriptionWriters => {
                counted_errors::<Host>(incident)?.stopped_at_a_row().then_some(FollowupOrigin::First)
            }
        }
    }

    fn from_input(
        question: PostgresQuestion,
        _: FollowupOrigin<'_>,
        incident: &Host::Incident,
        source: &Host::Capture,
        (basis, exported): (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Self::Proof>>> {
        match question {
            PostgresQuestion::TransactionMetadata => Ok(None),
            PostgresQuestion::SubscriptionWriters => {
                let subscription = stopped_subscription::<Host>(incident, &exported.record).map(Box::new);
                let proof =
                    subscription.map(|subscription| PostgresPrerequisite::ObservedStoppedSubscription { subscription });
                let target = source.target_partition().0.clone();
                Ok(proof.map(|proof| Nomination { basis: basis.clone(), target, proof }))
            }
        }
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
        (basis, target): (&DiagnosticEvidenceRef, &CollectionTarget),
        source: &Host::Capture,
        record: &Host::Record,
    ) -> bool {
        if let Some(subscription) = proof.stopped_subscription() {
            return subscription.is_the_one(subscription_id::<Host>(record), source.target_partition().0, target);
        }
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
        if let Some(subscription) = proof.stopped_subscription() {
            return subscription.opens(counted_errors::<Host>(incident), basis, incident.first());
        }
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
            Record: StatementRow<Row: StoredRow>,
            Incident: ShowsSignal<PostgresDiagnosticSignal> + ShowsIncident<PostgresDiagnosticIncident>,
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
            PostgresQuestion::SubscriptionWriters => {
                let answer = PostgresAnswer::from(Self::answer_about_subscription(read.read)?);
                answer.belongs_to(proof).then_some(answer).ok_or_else(|| locate_error!(invalid()))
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
        answer: &PostgresAnswer,
        proof: &Self::Proof,
        read: VerifiedRead<'_, Host>,
        _: bool,
    ) -> Result<()> {
        let is_gone = read.rows.missing_singleton();
        match answer {
            PostgresAnswer::TransactionMetadata(answer) => {
                let replayed = if is_gone { None } else { Some(Self::answer_about_transaction(read, proof)?) };
                answer.verify_reopened(replayed)
            }
            // Its only row can be out of the archive by now. The answer has kept what it said.
            PostgresAnswer::SubscriptionWriters(_) if is_gone => Ok(()),
            PostgresAnswer::SubscriptionWriters(answer) => {
                says_the_same(&**answer, &Self::answer_about_subscription(read)?)
            }
        }
    }

    /// A subscription is asked about once.
    fn continues(
        question: PostgresQuestion,
        earlier: &[(&Self::Proof, &PostgresAnswer)],
        incident: &Host::Incident,
        source: &Host::Capture,
        (reference, row): (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Self::Proof>>> {
        if question != PostgresQuestion::TransactionMetadata {
            return Ok(None);
        }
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
