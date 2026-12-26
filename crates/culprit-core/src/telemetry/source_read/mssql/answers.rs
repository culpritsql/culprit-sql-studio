//! Read SQL Server's answers from their verified rows, and compare a saved one with the rows that are left.
use super::{
    MssqlPrerequisite,
    database_followup::{compilation, component, log_rate, recent_compilations},
    execution_profile::current_execution_profile,
    output_grant::{grant_rows, output_grant},
    query_compilation::{compilation_candidates, query_compilation},
    relational_input::{definitions, relational_input, statement_definitions},
    temporary::{task_rows, temporary_resources},
    workers::worker_starvation,
};
use crate::facts::MssqlFact;
use crate::telemetry::source_read::{
    CollectionDescription, DiagnosticEpisode, DiagnosticEvidenceRef, ExportedRecord, IncidentJournal, VerifiedRead,
    invalid,
};
use culprit_model::{Result, locate_error};
use culprit_mssql::source_read::MssqlAnswer;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::own_followups::{FreshRead, Nomination, OwnAnswers};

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
                return answer.verify_selection(declared, complete, compilation_candidates(&read));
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
