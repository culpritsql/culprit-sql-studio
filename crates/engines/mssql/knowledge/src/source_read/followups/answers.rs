//! Read SQL Server's answers from their verified rows, and compare a saved one with the rows that are left.
use super::{super::MssqlAnswer, LendsFollowups, Proof, invalid};
use crate::{
    activity::session_context::MssqlSessionContext,
    facts::MssqlFact,
    plan_cache::definitions::{MssqlStatementPlan, scope},
    request_work::{
        memory::{ExecutionGrantObservation, MAX_REQUEST_MEMORY_OBSERVATIONS},
        task_space::TaskSpaceObservation,
    },
    resources::hyperscale_log_components::HyperscaleLogComponent,
    source_read::{
        MssqlQuestion,
        execution_profile::CurrentExecutionProfileAnswer,
        log_rate::LogRateAnswer,
        output_grant::OutputGrantRetentionAnswer,
        prerequisite::MssqlPrerequisite,
        query_compilation::{QueryCompilationAnswer, QueryCompilationSelection},
        recent_compilations::RecentCompilationsAnswer,
        relational_input::RelationalInputAnswer,
        statement_definitions::StatementDefinitionsAnswer,
        temporary::{MAX_TEMPORARY_ANSWER_TASKS, TemporaryResourceAnswer},
        workers::WorkerStarvationAnswer,
    },
};
use culprit_model::{Result, locate_error};
use culprit_protocol::{
    DiagnosticEvidenceRef, ExportedRecord,
    activity::{ActivityLock, RequestPoint, RequestSession},
    own_followups::{AnswerFact, FollowupCapture, FollowupRecord, FreshRead, Nomination, OwnAnswers, VerifiedRead},
    own_rows::Lends,
    source_observation::CollectionSource,
};

type GrantRow<'a, N, L> = AnswerFact<'a, ExecutionGrantObservation<RequestPoint<N, L>>>;
type TaskRow<'a, N, L> = AnswerFact<'a, TaskSpaceObservation<RequestPoint<N, L>>>;

impl<N, L: ActivityLock, Source, Row> MssqlFact<RequestPoint<N, L>, Source, Row>
where
    N: RequestSession + Lends<MssqlSessionContext>,
    RequestPoint<N, L>: Clone + PartialEq,
    Self: 'static,
{
    /// Every compilation under the number of the failed query, also those of another query that got this number later.
    fn failed_query<Host: LendsFollowups<Self, N, L>>(
        fresh: &FreshRead<'_, Host>,
        proof: &Proof<N, L>,
    ) -> Result<QueryCompilationSelection> {
        let FreshRead { source, read, .. } = fresh;
        let history = source.incident_history().ok_or_else(|| locate_error!(invalid()))?;
        let places = [source.target_partition(), read.rows.source().target_partition()];
        let query = proof.query_in(&history.query_ids, places[0], places[1]).ok_or_else(|| locate_error!(invalid()))?;
        QueryCompilationSelection::from_candidates(
            query,
            &read.receipts.result,
            read.rows.declared(),
            read.facts(Self::compilation),
        )
    }

    /// The runs that failed keep their own references and hour, whatever Query Store says about the query now.
    fn query_compilation<Host: LendsFollowups<Self, N, L>>(
        fresh: FreshRead<'_, Host>,
        proof: &Proof<N, L>,
    ) -> Result<QueryCompilationAnswer> {
        let selection = Self::failed_query::<Host>(&fresh, proof)?;
        let FreshRead { source, original, read } = fresh;
        let (Some(history), Some(runs)) = (source.incident_history(), original.runs()) else {
            return Err(locate_error!(invalid()));
        };
        QueryCompilationAnswer::from_runtime(read.receipts, source.source_name(), &history.interval, runs, selection)
    }

    /// No query is selected after a compile wait, because the waiting one has no plan yet.
    fn recent_compilations<Host: LendsFollowups<Self, N, L>>(
        read: VerifiedRead<'_, Host>,
    ) -> Result<RecentCompilationsAnswer> {
        let queries = read.facts(Self::compilation).collect::<Vec<_>>();
        RecentCompilationsAnswer::from_compilations(read.receipts, queries)
    }

    fn component(&self) -> Option<&HyperscaleLogComponent> {
        if let Self::HyperscaleLogComponent(point) = self { Some(point) } else { None }
    }

    fn log_rate<Host: LendsFollowups<Self, N, L>>(read: VerifiedRead<'_, Host>) -> Result<LogRateAnswer> {
        let components = read.facts(Self::component).collect::<Vec<_>>();
        LogRateAnswer::from_components(read.receipts, components)
    }

    fn statement_plan(&self) -> Option<&MssqlStatementPlan> {
        if let Self::MssqlStatementPlan(found) = self { Some(found) } else { None }
    }

    fn statement_definitions<Host: LendsFollowups<Self, N, L>>(
        read: VerifiedRead<'_, Host>,
        proof: &Proof<N, L>,
    ) -> Result<StatementDefinitionsAnswer> {
        let plans = read.facts(Self::statement_plan).collect::<Result<Vec<_>>>()?;
        StatementDefinitionsAnswer::from_plans(read.receipts, proof, plans)
    }

    /// The plan that the server kept, which says nothing about how this run of it went.
    fn relational_input<Host: LendsFollowups<Self, N, L>>(
        read: VerifiedRead<'_, Host>,
        proof: &Proof<N, L>,
    ) -> Result<RelationalInputAnswer> {
        let source = read.rows.source();
        let selected = read.optional_fact(|fact| scope::retained_plan(fact, source))?;
        RelationalInputAnswer::from_retained(read.receipts, proof, selected)
    }

    fn current_execution_profile<Host: LendsFollowups<Self, N, L>>(
        read: VerifiedRead<'_, Host>,
        proof: &Proof<N, L>,
    ) -> Result<CurrentExecutionProfileAnswer> {
        let proof = proof.execution().ok_or_else(|| locate_error!(invalid()))?;
        let (reference, point) =
            read.single_fact(
                |fact| {
                    if let Self::MssqlCurrentExecutionProfile(point) = fact { Some(point) } else { None }
                },
            )?;
        CurrentExecutionProfileAnswer::from_point(read.receipts, proof, reference, point)
    }

    fn grant_rows<'a, Host: LendsFollowups<Self, N, L>>(
        read: &VerifiedRead<'a, Host>,
    ) -> Result<Vec<GrantRow<'a, N, L>>> {
        read.facts_up_to(MAX_REQUEST_MEMORY_OBSERVATIONS, |fact| {
            if let Self::ExecutionGrant(grant) = fact { Some(&**grant) } else { None }
        })
    }

    /// What the request keeps reserved while its client takes the result. It says nothing about why the client is slow.
    fn output_grant<Host: LendsFollowups<Self, N, L>>(
        read: VerifiedRead<'_, Host>,
        proof: &Proof<N, L>,
    ) -> Result<OutputGrantRetentionAnswer> {
        let request = proof.output_wait_request().ok_or_else(|| locate_error!(invalid()))?;
        let grants = Self::grant_rows::<Host>(&read)?;
        OutputGrantRetentionAnswer::from_grants(read.receipts, request, &grants)
    }

    fn task_rows<'a, Host: LendsFollowups<Self, N, L>>(
        read: &VerifiedRead<'a, Host>,
    ) -> Result<Vec<TaskRow<'a, N, L>>> {
        read.facts_up_to(MAX_TEMPORARY_ANSWER_TASKS, |fact| {
            if let Self::TaskSpace(point) = fact { Some(&**point) } else { None }
        })
    }

    /// The tasks belong only to the transaction that held up the cleanup when it was first seen.
    fn temporary_resources<Host: LendsFollowups<Self, N, L>>(
        fresh: FreshRead<'_, Host>,
    ) -> Result<TemporaryResourceAnswer> {
        let boundary =
            Self::of_record::<Host>(fresh.original).and_then(Self::cleanup).ok_or_else(|| locate_error!(invalid()))?;
        let tasks = Self::task_rows::<Host>(&fresh.read)?;
        TemporaryResourceAnswer::from_tasks(fresh.read.receipts, boundary, &tasks)
    }

    fn worker_starvation<Host: LendsFollowups<Self, N, L>>(
        read: VerifiedRead<'_, Host>,
    ) -> Result<WorkerStarvationAnswer> {
        let (reference, point) =
            read.single_fact(|fact| if let Self::MssqlWorkerStarvation(point) = fact { Some(point) } else { None })?;
        WorkerStarvationAnswer::from_point(read.receipts, reference, point)
    }
}

impl<Host, N, L: ActivityLock, Source, Row> OwnAnswers<Host> for MssqlFact<RequestPoint<N, L>, Source, Row>
where
    N: RequestSession + Lends<MssqlSessionContext>,
    Host: LendsFollowups<Self, N, L>,
    RequestPoint<N, L>: Clone + PartialEq,
    Self: 'static,
{
    type Answer = MssqlAnswer;

    fn answer(question: MssqlQuestion, proof: &Self::Proof, fresh: FreshRead<'_, Host>) -> Result<MssqlAnswer> {
        let recent = proof.compilation_admission().is_some();
        Ok(match question {
            MssqlQuestion::TemporarySpaceContributors => Self::temporary_resources::<Host>(fresh)?.into(),
            MssqlQuestion::CompilationHistory if recent => Self::recent_compilations::<Host>(fresh.read)?.into(),
            MssqlQuestion::CompilationHistory => Self::query_compilation::<Host>(fresh, proof)?.into(),
            MssqlQuestion::HyperscaleLogComponents => Self::log_rate::<Host>(fresh.read)?.into(),
            MssqlQuestion::WorkerStarvation => Self::worker_starvation::<Host>(fresh.read)?.into(),
            MssqlQuestion::RelationalInputContext => Self::relational_input::<Host>(fresh.read, proof)?.into(),
            MssqlQuestion::CurrentExecutionProfile => {
                Self::current_execution_profile::<Host>(fresh.read, proof)?.into()
            }
            MssqlQuestion::OutputGrantRetention => Self::output_grant::<Host>(fresh.read, proof)?.into(),
            MssqlQuestion::StatementDefinitions => Self::statement_definitions::<Host>(fresh.read, proof)?.into(),
        })
    }

    fn answered(answer: &MssqlAnswer) -> MssqlQuestion {
        answer.question()
    }

    fn matches_participant(answer: &MssqlAnswer, proof: &Self::Proof) -> bool {
        answer.belongs_to(proof)
    }

    fn verify_reopened(
        answer: &MssqlAnswer,
        proof: &Self::Proof,
        read: VerifiedRead<'_, Host>,
        complete: bool,
    ) -> Result<()> {
        let declared = read.rows.declared();
        let missing = read.rows.missing_singleton();
        let matches = match answer {
            MssqlAnswer::QueryCompilation(answer) => {
                return answer.verify_selection(declared, complete, read.facts(Self::compilation));
            }
            MssqlAnswer::RecentCompilations(answer) => {
                return answer.verify_selection(complete, read.facts(Self::compilation));
            }
            MssqlAnswer::LogRate(answer) => return answer.verify_selection(complete, read.facts(Self::component)),
            MssqlAnswer::StatementDefinitions(answer) => {
                return answer
                    .verify_selection(complete, read.facts(Self::statement_plan).collect::<Result<Vec<_>>>()?);
            }
            MssqlAnswer::TemporaryResources(answer) => {
                return answer.verify_selection(declared, complete, &Self::task_rows::<Host>(&read)?);
            }
            MssqlAnswer::OutputGrantRetention(answer) => {
                let request = proof.output_wait_request().ok_or_else(|| locate_error!(invalid()))?;
                answer.verify_selection(request, declared, complete, &Self::grant_rows::<Host>(&read)?)?;
                return Ok(());
            }
            MssqlAnswer::RelationalInputs(answer) if missing => answer.selection.expects_definition(),
            MssqlAnswer::WorkerStarvation(_) | MssqlAnswer::CurrentExecutionProfile(_) if missing => true,
            MssqlAnswer::RelationalInputs(answer) => Self::relational_input::<Host>(read, proof)? == **answer,
            MssqlAnswer::WorkerStarvation(answer) => Self::worker_starvation::<Host>(read)? == **answer,
            MssqlAnswer::CurrentExecutionProfile(answer) => {
                Self::current_execution_profile::<Host>(read, proof)? == **answer
            }
        };
        matches.then_some(()).ok_or_else(|| locate_error!(invalid()))
    }

    fn continues(
        _: MssqlQuestion,
        _: &[(&Self::Proof, &MssqlAnswer)],
        _: &Host::Incident,
        _: &Host::Capture,
        _: (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Self::Proof>>> {
        Err(locate_error!(invalid()))
    }

    fn follows(_: &Self::Proof, _: &[(&Self::Proof, &MssqlAnswer)]) -> bool {
        true
    }

    fn is_due(_: &Self::Proof, _: &[(&Self::Proof, &MssqlAnswer)], _: u32) -> bool {
        true
    }

    /// The profile of the running statement can already show the inputs of the plan that the other question looks up.
    fn input_from<'a>(proof: &Self::Proof, earlier: &'a MssqlAnswer) -> Option<&'a DiagnosticEvidenceRef> {
        let (
            MssqlPrerequisite::ObservedCurrentRequestPlan { observation, context, .. },
            MssqlAnswer::CurrentExecutionProfile(profile),
        ) = (proof, earlier)
        else {
            return None;
        };
        profile.relational_input_reference(observation, context)
    }
}
