//! When SQL Server's questions are due, and what justifies them.
use super::{
    MssqlQuestion, current_work::CurrentWorkSelection, named_statement::NamedStatement,
    prerequisite::MssqlPrerequisite, prerequisite::selection::ReadTrigger, questions_about,
};
use crate::{
    activity::session_context::MssqlSessionContext,
    diagnostic_report::MssqlDiagnosticReport,
    diagnostic_signal::{MssqlDiagnosticSignal, original::MssqlOriginalCondition},
    facts::MssqlFact,
    operations::transactions::MssqlCleanupHorizon,
    plan_cache::definitions::scope::OriginalDefinitions,
    query_store::{RuntimeMeasurement, compilation::MssqlQueryCompilation, failure},
    read_sources::query_store::QUERY_COMPILATION,
    request_work::{
        memory::ExecutionGrantObservation,
        participant::{MssqlRequestFocus, is_about_original},
        task_space::TaskSpaceObservation,
    },
};
use culprit_model::{Result, locate_error};
use culprit_protocol::{
    CollectionStop, CollectionTarget, DiagnosticEvidenceRef, DiagnosticOriginalRow, ExportedRecord, NativeReadContext, RetainedRecord, SharedResourceKind,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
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

/// A question is only about a request that the incident is about, and that says which one it is.
fn may_ask_about<N: RequestSession, L: ActivityLock>(
    request: &ActivityRequestFocus<RequestPoint<N, L>>,
    is_its_incident: bool,
) -> Result<()> {
    if !is_its_incident || !request.is_valid() {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

impl<Request, Source, Row> MssqlFact<Request, Source, Row> {
    pub(super) fn compilation(&self) -> Option<&MssqlQueryCompilation> {
        if let Self::MssqlQueryCompilation(point) = self { Some(point) } else { None }
    }

    fn grant(&self) -> Option<&ExecutionGrantObservation<Request>> {
        if let Self::ExecutionGrant(grant) = self { Some(grant) } else { None }
    }

    fn cleanup(&self) -> Option<&MssqlCleanupHorizon> {
        if let Self::MssqlCleanupHorizon(horizon) = self { Some(horizon) } else { None }
    }

    pub(super) fn task_space(&self) -> Option<&TaskSpaceObservation<Request>> {
        if let Self::TaskSpace(task) = self { Some(task) } else { None }
    }
}

impl<N, L: ActivityLock, Source, Row> MssqlFact<RequestPoint<N, L>, Source, Row>
where
    N: RequestSession + Lends<MssqlSessionContext>,
    RequestPoint<N, L>: Clone + PartialEq,
    Self: 'static,
{
    pub(super) fn of_record<Host: LendsFollowups<Self, N, L>>(record: &Host::Record) -> Option<&Self> {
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
            // The incident's answer is always one about its own signal.
            Some(answer) => ReadTrigger::from_answer(answer),
            None if incident.is_unanswered() => ReadTrigger::from_wait(wait),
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
        may_ask_about(request, FollowupIncident::<Host>::is_about(incident, request))?;
        reference.validate_export(source, row)?;
        Ok(Some(Nomination {
            basis: request.parent.clone(),
            target: incident.scope().target.clone(),
            proof: MssqlPrerequisite::from_selected_work(reference, request, selection),
        }))
    }

    /// Whether the earlier answer is about this request, and its rows still say what called for the question. `None` if
    /// the question starts from something else than an answer to the incident.
    fn confirmed_by_answer<Host: LendsFollowups<Self, N, L>>(
        proof: &Proof<N, L>,
        (original_source, actor): (&Host::Capture, &RequestPoint<N, L>),
        source: &Host::Capture,
        rows: &[DiagnosticOriginalRow<'_, Host::Record>],
    ) -> Option<bool> {
        let context = original_source.read_context().ok();
        // A database says whether it takes writes. A whole server has no such role.
        let has_its_role = |context: &NativeReadContext| match &context.target {
            CollectionTarget::Shared(server) => server.kind == SharedResourceKind::Instance,
            _ => context.database_writable.is_some(),
        };
        let context = context.filter(|context| context.has_local_owner() && has_its_role(context));
        let asked: Option<&Self> = source.lend();
        Some(match (proof, asked.zip(context.as_ref())) {
            (
                MssqlPrerequisite::CompilationAdmission { observation },
                Some((Self::FocusedCompilationAdmissionScope { result }, context)),
            ) => {
                result.matches_original_request(original_source.source_name(), context, actor)
                    && source.answers_about(observation, rows)
            }
            (
                MssqlPrerequisite::AnsweredStatements { observation, statements },
                Some((Self::FocusedRequestMemoryScope { result }, context)),
            ) => {
                let grant = |record| Self::of_record::<Host>(record).and_then(Self::grant);
                let grants =
                    rows.iter().map(|row| Some((row.reference, grant(row.record)?))).collect::<Option<Vec<_>>>();
                is_about_original(&result.focus, original_source.source_name(), context, actor)
                    && grants.is_some_and(|grants| result.names(observation, statements, &grants))
            }
            (MssqlPrerequisite::CompilationAdmission { .. } | MssqlPrerequisite::AnsweredStatements { .. }, _) => false,
            _ => return None,
        })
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

    /// Whether the statement is still the one at which the recorded request was.
    fn names_its_statement(proof: &Proof<N, L>) -> bool {
        let MssqlPrerequisite::ObservedEndedRequest { request, statement } = proof else { return true };
        NamedStatement::of_request(request).is_some_and(|named| named == **statement)
    }

    /// The row of a task that keeps too much of tempdb, if the plan of its statement can be asked for.
    fn allocation_proof<Host: LendsFollowups<Self, N, L>>(
        incident: &Host::Incident,
        source: &Host::Capture,
        (reference, row): (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Proof<N, L>>>> {
        let task = Self::of_record::<Host>(&row.record).and_then(Self::task_space);
        let Some(named) = task.and_then(NamedStatement::of_task) else { return Ok(None) };
        let proof = MssqlPrerequisite::ObservedAllocation { statement: Box::new(named) };
        if !Self::trigger::<Host>(incident).is_some_and(|trigger| trigger.accepts(&proof)) {
            return Err(locate_error!(invalid()));
        }
        reference.validate_export(source, row)?;
        Ok(Some(Nomination { basis: reference.clone(), target: incident.scope().target.clone(), proof }))
    }
}

impl<Host, N, L: ActivityLock, Source, Row> OwnFollowups<Host> for MssqlFact<RequestPoint<N, L>, Source, Row>
where
    N: RequestSession + Lends<MssqlSessionContext>,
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
            FollowupOrigin::First if question == MssqlQuestion::StatementDefinitions => {
                Self::allocation_proof::<Host>(incident, source, row)
            }
            FollowupOrigin::First => Self::client_proof::<Host>(incident, source, row),
            FollowupOrigin::Continuation => Err(locate_error!(invalid())),
        }
    }

    fn from_asked(
        question: MssqlQuestion,
        _: &Host::Incident,
        asked: &ActivityRequestFocus<Host::Activity>,
    ) -> Result<Option<Nomination<Self::Proof>>> {
        let named = NamedStatement::of_request(asked).filter(|_| question == MssqlQuestion::StatementDefinitions);
        Ok(named.map(|named| {
            let proof = |request| MssqlPrerequisite::ObservedEndedRequest { request, statement: Box::new(named) };
            Nomination::of_request(asked.clone(), proof)
        }))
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
        let own = Self::of_record::<Host>(record);
        if let Some(task) = own.and_then(Self::task_space) {
            let MssqlPrerequisite::ObservedAllocation { statement } = proof else { return false };
            return NamedStatement::of_task(task).is_some_and(|named| named == **statement);
        }
        let cleanup = own.and_then(Self::cleanup);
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
        if let Some(confirmed) = Self::confirmed_by_answer::<Host>(proof, (original_source, actor), source, rows) {
            return confirmed;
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
            && Self::names_its_statement(proof)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::page_waits::identified_request;

    /// Otherwise a report would show the plan of one request as the reason why another one is slow.
    #[test]
    fn an_incident_asks_only_about_its_own_request() {
        let request = identified_request();
        assert!(may_ask_about(&request, true).is_ok());
        assert!(may_ask_about(&request, false).is_err());
        let mut nameless = request;
        nameless.original.key.session.id.clear();
        assert!(may_ask_about(&nameless, true).is_err() && may_ask_about(&nameless, false).is_err());
    }
}
