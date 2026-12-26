//! When SQL Server's questions are due, and what justifies them.
use super::{
    MssqlQuestion, current_work::CurrentWorkSelection, prerequisite::MssqlPrerequisite,
    prerequisite::selection::ReadTrigger, questions_about,
};
use crate::{
    diagnostic_report::MssqlDiagnosticReport,
    diagnostic_signal::{MssqlDiagnosticSignal, original::MssqlOriginalCondition},
    facts::MssqlFact,
    operations::transactions::MssqlCleanupHorizon,
    plan_cache::definitions::scope::OriginalDefinitions,
    query_store::{RuntimeMeasurement, compilation::MssqlQueryCompilation, failure},
    read_sources::query_store::QUERY_COMPILATION,
    request_work::participant::MssqlRequestFocus,
};
use culprit_model::{Result, locate_error};
use culprit_protocol::{
    CollectionStop, CollectionTarget, DiagnosticEvidenceRef, DiagnosticOriginalRow, ExportedRecord,
    LocalResourceReadScope, RetainedRecord,
    activity::{ActivityLock, RequestPoint, RequestSession},
    own_focus::AskingIncident,
    own_followups::{
        CauseQuestions, FollowupCapture, FollowupCause, FollowupHost, FollowupIncident, FollowupRecord, FoundRequest,
        Nomination, OwnFollowups,
    },
    own_rows::Lends,
    source_observation::CollectionSource,
    source_read::FollowupOrigin,
};

mod answers;

type Proof<N, L> = MssqlPrerequisite<RequestPoint<N, L>>;
type Found<'a, N, L> = (FoundRequest<'a, RequestPoint<N, L>>, CurrentWorkSelection<'a>);

/// A host whose captures, records and incidents lend SQL Server what its questions start from.
pub trait LendsFollowups<Own, N, L>:
    FollowupHost<
        Activity = RequestPoint<N, L>,
        Capture: Lends<Own> + OriginalDefinitions,
        Fact: Lends<Own>,
        Condition: Lends<MssqlOriginalCondition>,
        Runs = RuntimeMeasurement,
        Incident: AskingIncident<RequestPoint<N, L>, MssqlDiagnosticSignal, MssqlDiagnosticReport>,
    >
{
}

impl<Host, Own, N, L> LendsFollowups<Own, N, L> for Host where
    Host: FollowupHost<
            Activity = RequestPoint<N, L>,
            Capture: Lends<Own> + OriginalDefinitions,
            Fact: Lends<Own>,
            Condition: Lends<MssqlOriginalCondition>,
            Runs = RuntimeMeasurement,
            Incident: AskingIncident<RequestPoint<N, L>, MssqlDiagnosticSignal, MssqlDiagnosticReport>,
        >
{
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

impl<Request, Source, Row> MssqlFact<Request, Source, Row> {
    fn compilation(&self) -> Option<&MssqlQueryCompilation> {
        if let Self::MssqlQueryCompilation(point) = self { Some(point) } else { None }
    }

    fn cleanup(&self) -> Option<&MssqlCleanupHorizon> {
        if let Self::MssqlCleanupHorizon(horizon) = self { Some(horizon) } else { None }
    }
}

impl<N: RequestSession, L: ActivityLock, Source, Row> MssqlFact<RequestPoint<N, L>, Source, Row>
where
    RequestPoint<N, L>: Clone + PartialEq,
    Self: 'static,
{
    fn of_record<Host: LendsFollowups<Self, N, L>>(record: &Host::Record) -> Option<&Self> {
        record.own_fact()?.lend()
    }

    /// What the incident found out so far that one of SQL Server's questions can start from.
    fn trigger<Host: LendsFollowups<Self, N, L>>(incident: &Host::Incident) -> Option<ReadTrigger<'_>> {
        if let Some(cause) = incident.cause() {
            return ReadTrigger::from_cause(cause);
        }
        if let Some(condition) = incident.own_condition() {
            return ReadTrigger::from_original(condition.lend()?);
        }
        let wait = incident.own_signal()?;
        match incident.own_answer() {
            Some(MssqlDiagnosticReport::CompilationAdmission { report }) => ReadTrigger::from_wait(wait, Some(report)),
            None if incident.is_unanswered() => ReadTrigger::from_wait(wait, None),
            _ => None,
        }
    }

    /// The request in this row of its counters, if the row says enough for the question.
    fn selected_work<'a, Host: LendsFollowups<Self, N, L>>(
        question: MssqlQuestion,
        source: &'a Host::Capture,
        record: &'a Host::Record,
    ) -> Result<Option<Found<'a, N, L>>> {
        let Some(point) = Self::of_record::<Host>(record).and_then(Self::current_request_work) else { return Ok(None) };
        let Some(found) = source.found_request(record)? else { return Ok(None) };
        let selection = CurrentWorkSelection::from_plan(question, found.read_until, &point.work.current_plan)?;
        Ok(selection.map(|selection| (found, selection)))
    }

    /// A request that has run for long, from the row that shows what it's at work on.
    fn work_proof<Host: LendsFollowups<Self, N, L>>(
        question: MssqlQuestion,
        incident: &Host::Incident,
        source: &Host::Capture,
        (reference, row): (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Proof<N, L>>>> {
        let Some((found, selection)) = Self::selected_work::<Host>(question, source, &row.record)? else {
            return Ok(None);
        };
        let request = found.request;
        if !FollowupIncident::<Host>::is_about(incident, request) || request.partition.native_epoch().is_none() {
            return Err(locate_error!(invalid()));
        }
        reference.validate_export(source, row)?;
        Ok(Some(Nomination {
            basis: request.parent.clone(),
            target: incident.scope().target.clone(),
            proof: MssqlPrerequisite::from_selected_work(reference, request, selection),
        }))
    }

    /// The row in which a poll saw a request wait for its client, if that request can still be named.
    fn client_proof<Host: LendsFollowups<Self, N, L>>(
        incident: &Host::Incident,
        source: &Host::Capture,
        row: (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Proof<N, L>>>> {
        let request = incident.request_in(source, row)?;
        let Some(request) = request.filter(MssqlRequestFocus::waits_for_its_client) else { return Ok(None) };
        let found = Nomination::of_request(request, |request| MssqlPrerequisite::ObservedClientOutputWait { request });
        let justified = Self::trigger::<Host>(incident).is_some_and(|trigger| trigger.accepts(&found.proof));
        justified.then_some(Some(found)).ok_or_else(|| locate_error!(invalid()))
    }
}

impl<Host, N: RequestSession, L: ActivityLock, Source, Row> OwnFollowups<Host>
    for MssqlFact<RequestPoint<N, L>, Source, Row>
where
    Host: LendsFollowups<Self, N, L>,
    RequestPoint<N, L>: Clone + PartialEq,
    Self: 'static,
{
    type Proof = Proof<N, L>;

    fn questions_about(cause: &FollowupCause<'_>) -> CauseQuestions<MssqlQuestion> {
        questions_about(cause)
    }

    fn nominate(question: MssqlQuestion, incident: &Host::Incident) -> Option<Self::Proof> {
        Self::trigger::<Host>(incident)?.nominate(question)
    }

    fn origin(question: MssqlQuestion, incident: &Host::Incident) -> Option<FollowupOrigin<'_>> {
        Self::trigger::<Host>(incident)?.followup(question)
    }

    fn from_input(
        question: MssqlQuestion,
        origin: FollowupOrigin<'_>,
        incident: &Host::Incident,
        source: &Host::Capture,
        row: (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Self::Proof>>> {
        match origin {
            FollowupOrigin::Report(_) => Self::work_proof::<Host>(question, incident, source, row),
            FollowupOrigin::First => Self::client_proof::<Host>(incident, source, row),
            FollowupOrigin::Continuation => Err(locate_error!(invalid())),
        }
    }

    fn asked(proof: &Self::Proof) -> MssqlQuestion {
        proof.question()
    }

    fn matches_original(
        proof: &Self::Proof,
        (basis, target): (&DiagnosticEvidenceRef, &CollectionTarget),
        source: &Host::Capture,
        record: &Host::Record,
    ) -> bool {
        if let Some(original) = record.activity() {
            return proof.matches_activity(source, original, target, basis);
        }
        if let Some(runs) = record.runs() {
            let engine = source.target_partition().0.engine();
            let failure = failure::from_runtime(&engine, source.source_name(), runs);
            return source.incident_history().is_some()
                && failure.is_some_and(|failure| proof.matches_failure(&failure));
        }
        let cleanup = Self::of_record::<Host>(record).and_then(Self::cleanup);
        let boundary = cleanup.and_then(|horizon| horizon.oldest_confirmed.as_deref());
        let condition = source.own_condition(record);
        condition
            .as_ref()
            .and_then(Lends::lend)
            .is_some_and(|condition| proof.matches_original_condition(condition, boundary))
    }

    fn matches_input(
        proof: &Self::Proof,
        (basis, original_source, original): (&DiagnosticEvidenceRef, &Host::Capture, &Host::Record),
        source: &Host::Capture,
        rows: &[DiagnosticOriginalRow<'_, Host::Record>],
    ) -> bool {
        let Some(actor) = original.activity() else { return false };
        if let MssqlPrerequisite::CompilationAdmission { observation } = proof {
            let asked: Option<&Self> = source.lend();
            let (Some(Self::FocusedCompilationAdmissionScope { result }), Ok(context)) =
                (asked, original_source.read_context())
            else {
                return false;
            };
            return LocalResourceReadScope::from_context(&context).is_ok()
                && result.matches_original_request(original_source.source_name(), &context, actor)
                && source.answers_about(observation, rows);
        }
        let [row] = rows else { return false };
        let Ok(Some(found)) = source.found_request(row.record) else { return false };
        found.request.matches_parent(original_source, actor, basis)
            && <Self as OwnFollowups<Host>>::nominated_by(proof, source, row)
    }

    fn nominated_by(
        proof: &Self::Proof,
        source: &Host::Capture,
        row: &DiagnosticOriginalRow<'_, Host::Record>,
    ) -> bool {
        let work = Self::selected_work::<Host>(proof.question(), source, row.record);
        let Ok(Some((found, selection))) = work else { return false };
        *proof == MssqlPrerequisite::from_selected_work(row.reference, found.request, selection)
            && row.reference.validate_canonical_record(source, row.record).is_ok()
    }

    fn fits_incident(proof: &Self::Proof, basis: &DiagnosticEvidenceRef, incident: &Host::Incident) -> bool {
        let request = proof.recorded_execution_request();
        proof.matches_episode_basis(basis, incident.first())
            && request.is_none_or(|request| FollowupIncident::<Host>::is_about(incident, request))
            && Self::trigger::<Host>(incident).is_some_and(|trigger| trigger.accepts(proof))
    }

    fn matches_scope(_: &Self::Proof, _: &Host::Fact) -> bool {
        false
    }

    /// Only the rows of other queries are left out. The answer has to see and refuse whatever doesn't belong to its
    /// read: a row that isn't about a query, or that another source brought.
    fn keeps(proof: &Self::Proof, record: &Host::Record) -> bool {
        let compiled = Self::of_record::<Host>(record).and_then(Self::compilation);
        proof.result_query().zip(compiled).is_none_or(|(query, compiled)| {
            compiled.identity.query_id == query.query_id
                || !record.native_identity().is_operational_from(QUERY_COMPILATION.id)
        })
    }
}
