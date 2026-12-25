use super::database_followup::{compilation, component};
use crate::telemetry::source_read::{answer::response::SourceReadResponse, invalid};
use crate::telemetry::{SourceReadFocus, SourceReadPrerequisite};
use culprit_model::i18n::Message;
use culprit_model::{Result, locate_error};
use culprit_mssql::source_read::execution_profile::CurrentExecutionProfileAnswer;
use culprit_mssql::source_read::log_rate::LogRateAnswer;
use culprit_mssql::source_read::output_grant::OutputGrantRetentionAnswer;
use culprit_mssql::source_read::recent_compilations::RecentCompilationsAnswer;
use culprit_mssql::source_read::relational_input::RelationalInputAnswer;
use culprit_mssql::source_read::statement_definitions::StatementDefinitionsAnswer;
use culprit_mssql::source_read::workers::WorkerStarvationAnswer;
use culprit_mssql::source_read::{query_compilation::QueryCompilationAnswer, temporary::TemporaryResourceAnswer};
use culprit_mssql_portable::capture::MssqlQuestion;

native_answers!(MssqlAnswer, MssqlQuestion, read,
    TemporaryResources(TemporaryResourceAnswer) => TemporarySpaceContributors(read.response.temporary_resources(read.original)),
    RecentCompilations(RecentCompilationsAnswer) => CompilationHistory if read.focus.follows_compile_wait() => (read.response.recent_compilations()),
    QueryCompilation(QueryCompilationAnswer) => CompilationHistory(read.response.query_compilation(read.focus, read.original_source, read.original)),
    LogRate(LogRateAnswer) => HyperscaleLogComponents(read.response.log_rate()),
    WorkerStarvation(WorkerStarvationAnswer) => WorkerStarvation(read.response.worker_starvation()),
    RelationalInputs(RelationalInputAnswer) => RelationalInputContext(read.response.relational_input(read.focus)),
    CurrentExecutionProfile(CurrentExecutionProfileAnswer) => CurrentExecutionProfile(read.response.current_execution_profile(read.focus)),
    OutputGrantRetention(OutputGrantRetentionAnswer) => OutputGrantRetention(read.response.output_grant(read.focus)),
    StatementDefinitions(StatementDefinitionsAnswer) => StatementDefinitions(read.response.statement_definitions(read.focus)),
);

impl MssqlAnswer {
    pub(in crate::telemetry::source_read) fn matches_participant(&self, focus: &SourceReadFocus) -> bool {
        let SourceReadPrerequisite::Mssql(proof) = &focus.prerequisite else { return false };
        match self {
            Self::TemporaryResources(_) | Self::WorkerStarvation(_) | Self::LogRate(_) => true,
            Self::RecentCompilations(_) => focus.follows_compile_wait(),
            Self::QueryCompilation(answer) => answer.matches_prerequisite(proof),
            Self::RelationalInputs(answer) => answer.matches_prerequisite(proof),
            Self::StatementDefinitions(answer) => answer.matches_prerequisite(proof),
            Self::CurrentExecutionProfile(answer) => {
                focus.execution_prerequisite().is_some_and(|proof| answer.matches_prerequisite(proof))
            }
            Self::OutputGrantRetention(answer) => focus.matches_output_grant_answer(answer),
        }
    }

    pub(in crate::telemetry::source_read) fn verify_reopened_selection(
        &self,
        focus: &SourceReadFocus,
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
                let request = focus.output_request().ok_or_else(|| locate_error!(invalid()))?;
                answer.verify_selection(request, response.rows.declared(), complete, &response.grant_rows()?)?;
                return Ok(());
            }
            Self::RelationalInputs(answer) if response.rows.missing_singleton() => {
                answer.selection.expects_definition()
            }
            Self::WorkerStarvation(_) | Self::CurrentExecutionProfile(_) if response.rows.missing_singleton() => true,
            Self::RelationalInputs(answer) => response.relational_input(focus)? == **answer,
            Self::WorkerStarvation(answer) => response.worker_starvation()? == **answer,
            Self::CurrentExecutionProfile(answer) => response.current_execution_profile(focus)? == **answer,
        };
        matches.then_some(()).ok_or_else(|| locate_error!(invalid()))
    }

    pub(crate) fn history_next_step(&self) -> Option<Message> {
        matches!(self, Self::TemporaryResources(_)).then(culprit_mssql::incident_history::temporary_resource_followup)
    }
}
