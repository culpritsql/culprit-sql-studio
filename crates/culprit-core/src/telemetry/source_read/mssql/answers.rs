use crate::telemetry::{SourceReadFocus, SourceReadPrerequisite};
use culprit_model::i18n::Message;
use culprit_mssql::source_read::execution_profile::CurrentExecutionProfileAnswer;
use culprit_mssql::source_read::output_grant::OutputGrantRetentionAnswer;
use culprit_mssql::source_read::relational_input::RelationalInputAnswer;
use culprit_mssql::source_read::workers::WorkerStarvationAnswer;
use culprit_mssql::source_read::{query_compilation::QueryCompilationAnswer, temporary::TemporaryResourceAnswer};
use culprit_mssql_portable::capture::MssqlQuestion;

native_answers!(MssqlAnswer, MssqlQuestion, capture_only = [HyperscaleLogComponents],
    TemporaryResources(TemporaryResourceAnswer) => TemporarySpaceContributors(temporary_resource_answer),
    QueryCompilation(QueryCompilationAnswer) => CompilationHistory(query_compilation_answer),
    WorkerStarvation(WorkerStarvationAnswer) => WorkerStarvation(worker_starvation_answer),
    RelationalInputs(RelationalInputAnswer) => RelationalInputContext(relational_input_answer),
    CurrentExecutionProfile(CurrentExecutionProfileAnswer) => CurrentExecutionProfile(current_execution_profile_answer),
    OutputGrantRetention(OutputGrantRetentionAnswer) => OutputGrantRetention(output_grant_answer),
);

impl MssqlAnswer {
    pub(in crate::telemetry::source_read) fn matches_participant(&self, focus: &SourceReadFocus) -> bool {
        let SourceReadPrerequisite::Mssql(proof) = &focus.prerequisite else { return false };
        match self {
            Self::TemporaryResources(_) | Self::WorkerStarvation(_) => true,
            Self::QueryCompilation(answer) => answer.matches_prerequisite(proof),
            Self::RelationalInputs(answer) => answer.matches_prerequisite(proof),
            Self::CurrentExecutionProfile(answer) => {
                focus.execution_prerequisite().is_some_and(|proof| answer.matches_prerequisite(proof))
            }
            Self::OutputGrantRetention(answer) => focus.matches_output_grant_answer(answer),
        }
    }
}

impl MssqlAnswer {
    pub(crate) fn history_next_step(&self) -> Option<Message> {
        matches!(self, Self::TemporaryResources(_)).then(culprit_mssql::incident_history::temporary_resource_followup)
    }
}
