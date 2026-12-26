//! Read SQL Server's answers from their verified rows, and compare a saved one with the rows that are left.
use super::MssqlPrerequisite;
use super::database_followup::{compilation, component};
use crate::telemetry::source_read::{
    IncidentJournal,
    answer::{SourceReadOriginals, response::SourceReadResponse},
    invalid,
};
use culprit_model::{Result, locate_error};
use culprit_mssql::{facts::MssqlFact, source_read::MssqlAnswer};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::own_followups::{OwnAnswer, OwnAnswers};

impl OwnAnswers<IncidentJournal> for MssqlFact<(), (), ()> {
    type Answer = MssqlAnswer;

    fn answer(
        question: MssqlQuestion,
        proof: &MssqlPrerequisite,
        SourceReadOriginals { original_source, original, response }: SourceReadOriginals<'_>,
    ) -> Result<MssqlAnswer> {
        Ok(match question {
            MssqlQuestion::TemporarySpaceContributors => response.temporary_resources(original)?.into(),
            MssqlQuestion::CompilationHistory if proof.compilation_admission().is_some() => {
                response.recent_compilations()?.into()
            }
            MssqlQuestion::CompilationHistory => response.query_compilation(proof, original_source, original)?.into(),
            MssqlQuestion::HyperscaleLogComponents => response.log_rate()?.into(),
            MssqlQuestion::WorkerStarvation => response.worker_starvation()?.into(),
            MssqlQuestion::RelationalInputContext => response.relational_input(proof)?.into(),
            MssqlQuestion::CurrentExecutionProfile => response.current_execution_profile(proof)?.into(),
            MssqlQuestion::OutputGrantRetention => response.output_grant(proof)?.into(),
            MssqlQuestion::StatementDefinitions => response.statement_definitions(proof)?.into(),
        })
    }

    fn answered(answer: &MssqlAnswer) -> MssqlQuestion {
        answer.question()
    }
}

impl OwnAnswer<IncidentJournal> for MssqlAnswer {
    type Proof = MssqlPrerequisite;

    fn matches_participant(&self, proof: &MssqlPrerequisite) -> bool {
        self.belongs_to(proof)
    }

    fn verify_reopened(
        &self,
        proof: &MssqlPrerequisite,
        response: SourceReadResponse<'_>,
        complete: bool,
    ) -> Result<()> {
        let matches = match self {
            Self::QueryCompilation(answer) => {
                return answer.verify_selection(response.rows.declared(), complete, response.compilation_candidates());
            }
            Self::RecentCompilations(answer) => return answer.verify_selection(complete, response.facts(compilation)),
            Self::LogRate(answer) => return answer.verify_selection(complete, response.facts(component)),
            Self::StatementDefinitions(answer) => return answer.verify_selection(complete, response.definitions()),
            Self::TemporaryResources(answer) => {
                return answer.verify_selection(response.rows.declared(), complete, &response.task_rows()?);
            }
            Self::OutputGrantRetention(answer) => {
                let request = proof.output_wait_request().ok_or_else(|| locate_error!(invalid()))?;
                answer.verify_selection(request, response.rows.declared(), complete, &response.grant_rows()?)?;
                return Ok(());
            }
            Self::RelationalInputs(answer) if response.rows.missing_singleton() => {
                answer.selection.expects_definition()
            }
            Self::WorkerStarvation(_) | Self::CurrentExecutionProfile(_) if response.rows.missing_singleton() => true,
            Self::RelationalInputs(answer) => response.relational_input(proof)? == **answer,
            Self::WorkerStarvation(answer) => response.worker_starvation()? == **answer,
            Self::CurrentExecutionProfile(answer) => response.current_execution_profile(proof)? == **answer,
        };
        matches.then_some(()).ok_or_else(|| locate_error!(invalid()))
    }
}
