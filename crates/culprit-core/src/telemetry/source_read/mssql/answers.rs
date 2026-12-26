//! Read SQL Server's answers from their verified rows, and compare a saved one with the rows that are left.
use super::{
    MssqlPrerequisite,
    followups::{cleanup, compilation, own_fact},
};
use crate::facts::MssqlFact;
use crate::telemetry::source_read::{
    CollectionDescription, DiagnosticEpisode, DiagnosticEvidenceRef, ExportedRecord, IncidentJournal, VerifiedRead,
    invalid,
};
use crate::telemetry::{ExecutionGrantObservation, TaskSpaceObservation};
use culprit_model::{Result, locate_error};
use culprit_mssql::{
    plan_cache::definitions::{MssqlCachedDefinition, scope},
    request_work::memory::MAX_REQUEST_MEMORY_OBSERVATIONS,
    resources::hyperscale_log_components::HyperscaleLogComponent,
    source_read::{
        MssqlAnswer,
        execution_profile::CurrentExecutionProfileAnswer,
        log_rate::LogRateAnswer,
        output_grant::OutputGrantRetentionAnswer,
        query_compilation::{QueryCompilationAnswer, QueryCompilationSelection},
        recent_compilations::RecentCompilationsAnswer,
        relational_input::RelationalInputAnswer,
        statement_definitions::StatementDefinitionsAnswer,
        temporary::{MAX_TEMPORARY_ANSWER_TASKS, TemporaryResourceAnswer},
        workers::WorkerStarvationAnswer,
    },
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{
    own_followups::{AnswerFact, FollowupCapture, FollowupRecord, FreshRead, Nomination, OwnAnswers},
    source_observation::CollectionSource,
};

/// Every compilation under the number of the failed query, also those of another query that got this number later.
fn failed_query(
    fresh: &FreshRead<'_, IncidentJournal>,
    proof: &MssqlPrerequisite,
) -> Result<QueryCompilationSelection> {
    let FreshRead { source, read, .. } = fresh;
    let history = source.incident_history().ok_or_else(|| locate_error!(invalid()))?;
    let places = [source.target_partition(), read.rows.source().target_partition()];
    let query = proof.query_in(&history.query_ids, places[0], places[1]).ok_or_else(|| locate_error!(invalid()))?;
    QueryCompilationSelection::from_candidates(
        query,
        &read.receipts.result,
        read.rows.declared(),
        read.facts(compilation),
    )
}

/// The runs that failed keep their own references and hour, whatever Query Store says about the query now.
fn query_compilation(
    fresh: FreshRead<'_, IncidentJournal>,
    proof: &MssqlPrerequisite,
) -> Result<QueryCompilationAnswer> {
    let selection = failed_query(&fresh, proof)?;
    let FreshRead { source, original, read } = fresh;
    let (Some(history), Some(runs)) = (source.incident_history(), original.runs()) else {
        return Err(locate_error!(invalid()));
    };
    QueryCompilationAnswer::from_runtime(read.receipts, source.source_name(), &history.interval, runs, selection)
}

/// No query is selected after a compile wait, because the waiting one has no plan yet.
fn recent_compilations(read: VerifiedRead<'_>) -> Result<RecentCompilationsAnswer> {
    let queries = read.facts(compilation).collect::<Vec<_>>();
    RecentCompilationsAnswer::from_compilations(read.receipts, queries)
}

fn component(fact: &MssqlFact) -> Option<&HyperscaleLogComponent> {
    if let MssqlFact::HyperscaleLogComponent(point) = fact { Some(point) } else { None }
}

fn log_rate(read: VerifiedRead<'_>) -> Result<LogRateAnswer> {
    let components = read.facts(component).collect::<Vec<_>>();
    LogRateAnswer::from_components(read.receipts, components)
}

fn definitions<'a>(read: &VerifiedRead<'a>) -> impl Iterator<Item = Result<AnswerFact<'a, MssqlCachedDefinition>>> {
    let source = read.rows.source();
    read.facts(move |fact| scope::cached_definition(fact, source))
}

fn statement_definitions(read: VerifiedRead<'_>, proof: &MssqlPrerequisite) -> Result<StatementDefinitionsAnswer> {
    let definitions = definitions(&read).collect::<Vec<_>>();
    StatementDefinitionsAnswer::from_definitions(read.receipts, proof, definitions)
}

/// The plan that the server kept, which says nothing about how this run of it went.
fn relational_input(read: VerifiedRead<'_>, proof: &MssqlPrerequisite) -> Result<RelationalInputAnswer> {
    let source = read.rows.source();
    let selected = read.optional_fact(|fact| scope::retained_plan(fact, source))?;
    RelationalInputAnswer::from_retained(read.receipts, proof, selected)
}

fn current_execution_profile(
    read: VerifiedRead<'_>,
    proof: &MssqlPrerequisite,
) -> Result<CurrentExecutionProfileAnswer> {
    let proof = proof.execution().ok_or_else(|| locate_error!(invalid()))?;
    let (reference, point) =
        read.single_fact(
            |fact| {
                if let MssqlFact::MssqlCurrentExecutionProfile(point) = fact { Some(point) } else { None }
            },
        )?;
    CurrentExecutionProfileAnswer::from_point(read.receipts, proof, reference, point)
}

fn grant_rows<'a>(read: &VerifiedRead<'a>) -> Result<Vec<AnswerFact<'a, ExecutionGrantObservation>>> {
    read.facts_up_to(MAX_REQUEST_MEMORY_OBSERVATIONS, |fact| {
        if let MssqlFact::ExecutionGrant(grant) = fact { Some(&**grant) } else { None }
    })
}

/// What the request keeps reserved while its client takes the result. It says nothing about why the client is slow.
fn output_grant(read: VerifiedRead<'_>, proof: &MssqlPrerequisite) -> Result<OutputGrantRetentionAnswer> {
    let request = proof.output_wait_request().ok_or_else(|| locate_error!(invalid()))?;
    let grants = grant_rows(&read)?;
    OutputGrantRetentionAnswer::from_grants(read.receipts, request, &grants)
}

fn task_rows<'a>(read: &VerifiedRead<'a>) -> Result<Vec<AnswerFact<'a, TaskSpaceObservation>>> {
    read.facts_up_to(MAX_TEMPORARY_ANSWER_TASKS, |fact| {
        if let MssqlFact::TaskSpace(point) = fact { Some(&**point) } else { None }
    })
}

/// The tasks belong only to the transaction that held up the cleanup when it was first seen.
fn temporary_resources(fresh: FreshRead<'_, IncidentJournal>) -> Result<TemporaryResourceAnswer> {
    let boundary = own_fact(fresh.original).and_then(cleanup).ok_or_else(|| locate_error!(invalid()))?;
    let tasks = task_rows(&fresh.read)?;
    TemporaryResourceAnswer::from_tasks(fresh.read.receipts, boundary, &tasks)
}

fn worker_starvation(read: VerifiedRead<'_>) -> Result<WorkerStarvationAnswer> {
    let (reference, point) =
        read.single_fact(|fact| if let MssqlFact::MssqlWorkerStarvation(point) = fact { Some(point) } else { None })?;
    WorkerStarvationAnswer::from_point(read.receipts, reference, point)
}

impl OwnAnswers<IncidentJournal> for MssqlFact {
    type Answer = MssqlAnswer;

    fn answer(
        question: MssqlQuestion,
        proof: &MssqlPrerequisite,
        fresh: FreshRead<'_, IncidentJournal>,
    ) -> Result<MssqlAnswer> {
        let recent = proof.compilation_admission().is_some();
        Ok(match question {
            MssqlQuestion::TemporarySpaceContributors => temporary_resources(fresh)?.into(),
            MssqlQuestion::CompilationHistory if recent => recent_compilations(fresh.read)?.into(),
            MssqlQuestion::CompilationHistory => query_compilation(fresh, proof)?.into(),
            MssqlQuestion::HyperscaleLogComponents => log_rate(fresh.read)?.into(),
            MssqlQuestion::WorkerStarvation => worker_starvation(fresh.read)?.into(),
            MssqlQuestion::RelationalInputContext => relational_input(fresh.read, proof)?.into(),
            MssqlQuestion::CurrentExecutionProfile => current_execution_profile(fresh.read, proof)?.into(),
            MssqlQuestion::OutputGrantRetention => output_grant(fresh.read, proof)?.into(),
            MssqlQuestion::StatementDefinitions => statement_definitions(fresh.read, proof)?.into(),
        })
    }

    fn answered(answer: &MssqlAnswer) -> MssqlQuestion {
        answer.question()
    }

    fn matches_participant(answer: &MssqlAnswer, proof: &MssqlPrerequisite) -> bool {
        answer.belongs_to(proof)
    }

    fn verify_reopened(
        answer: &MssqlAnswer,
        proof: &MssqlPrerequisite,
        read: VerifiedRead<'_>,
        complete: bool,
    ) -> Result<()> {
        let declared = read.rows.declared();
        let missing = read.rows.missing_singleton();
        let matches = match answer {
            MssqlAnswer::QueryCompilation(answer) => {
                return answer.verify_selection(declared, complete, read.facts(compilation));
            }
            MssqlAnswer::RecentCompilations(answer) => {
                return answer.verify_selection(complete, read.facts(compilation));
            }
            MssqlAnswer::LogRate(answer) => return answer.verify_selection(complete, read.facts(component)),
            MssqlAnswer::StatementDefinitions(answer) => return answer.verify_selection(complete, definitions(&read)),
            MssqlAnswer::TemporaryResources(answer) => {
                return answer.verify_selection(declared, complete, &task_rows(&read)?);
            }
            MssqlAnswer::OutputGrantRetention(answer) => {
                let request = proof.output_wait_request().ok_or_else(|| locate_error!(invalid()))?;
                answer.verify_selection(request, declared, complete, &grant_rows(&read)?)?;
                return Ok(());
            }
            MssqlAnswer::RelationalInputs(answer) if missing => answer.selection.expects_definition(),
            MssqlAnswer::WorkerStarvation(_) | MssqlAnswer::CurrentExecutionProfile(_) if missing => true,
            MssqlAnswer::RelationalInputs(answer) => relational_input(read, proof)? == **answer,
            MssqlAnswer::WorkerStarvation(answer) => worker_starvation(read)? == **answer,
            MssqlAnswer::CurrentExecutionProfile(answer) => current_execution_profile(read, proof)? == **answer,
        };
        matches.then_some(()).ok_or_else(|| locate_error!(invalid()))
    }

    fn continues(
        _: MssqlQuestion,
        _: &[(&MssqlPrerequisite, &MssqlAnswer)],
        _: &DiagnosticEpisode,
        _: &CollectionDescription,
        _: (&DiagnosticEvidenceRef, &ExportedRecord),
    ) -> Result<Option<Nomination<MssqlPrerequisite>>> {
        Err(locate_error!(invalid()))
    }

    fn follows(_: &MssqlPrerequisite, _: &[(&MssqlPrerequisite, &MssqlAnswer)]) -> bool {
        true
    }

    fn is_due(_: &MssqlPrerequisite, _: &[(&MssqlPrerequisite, &MssqlAnswer)], _: u32) -> bool {
        true
    }
}
