//! The answers to SQL Server's follow-up questions, and which proof each of them belongs to.
use super::{
    MssqlQuestion, execution_profile::CurrentExecutionProfileAnswer, log_rate::LogRateAnswer,
    output_grant::OutputGrantRetentionAnswer, prerequisite::MssqlPrerequisite,
    query_compilation::QueryCompilationAnswer, recent_compilations::RecentCompilationsAnswer,
    relational_input::RelationalInputAnswer, statement_definitions::StatementDefinitionsAnswer,
    temporary::TemporaryResourceAnswer, workers::WorkerStarvationAnswer,
};
use crate::incident_history::{output_retention, temporary_resource_followup};
use culprit_model::i18n::Message;
use culprit_protocol::activity::{ActivityLock, RequestPoint, RequestSession};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

culprit_protocol::own_answers! {
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
    #[serde(tag = "kind", content = "answer", rename_all = "kebab-case", deny_unknown_fields)]
    pub enum MssqlAnswer to MssqlQuestion {
        TemporaryResources(TemporaryResourceAnswer) => TemporarySpaceContributors,
        RecentCompilations(RecentCompilationsAnswer) => CompilationHistory,
        QueryCompilation(QueryCompilationAnswer) => CompilationHistory,
        LogRate(LogRateAnswer) => HyperscaleLogComponents,
        WorkerStarvation(WorkerStarvationAnswer) => WorkerStarvation,
        RelationalInputs(RelationalInputAnswer) => RelationalInputContext,
        CurrentExecutionProfile(CurrentExecutionProfileAnswer) => CurrentExecutionProfile,
        OutputGrantRetention(OutputGrantRetentionAnswer) => OutputGrantRetention,
        StatementDefinitions(StatementDefinitionsAnswer) => StatementDefinitions,
    }
    {
        /// What waits for a page asks its general question again. A further question is about that one request alone.
        fn came_too_late(&self) -> bool {
            false
        }

        fn next_step(&self) -> Option<Message> {
            matches!(self, Self::TemporaryResources(_)).then(temporary_resource_followup)
        }

        fn history(&self) -> Vec<Message> {
            match self {
                Self::TemporaryResources(value) => value.incident_history_words(),
                Self::QueryCompilation(value) => value.incident_history_words(),
                Self::RecentCompilations(value) => value.incident_history_words().collect(),
                Self::LogRate(value) => value.incident_history_words().collect(),
                Self::RelationalInputs(value) => value.incident_history_words(),
                Self::OutputGrantRetention(_) => vec![output_retention()],
                Self::StatementDefinitions(value) => value.incident_history_words().collect(),
                Self::WorkerStarvation(value) => value.incident_history_words().collect(),
                Self::CurrentExecutionProfile(value) => value.incident_history_words().collect(),
            }
        }

        fn without_capture(&self) -> Option<Message> {
            None
        }
    }
}

impl MssqlAnswer {
    /// Whether it is about the request, the query or the statements that the proof names.
    pub fn belongs_to<N: RequestSession, L: ActivityLock>(&self, proof: &MssqlPrerequisite<RequestPoint<N, L>>) -> bool
    where
        RequestPoint<N, L>: PartialEq,
    {
        match self {
            Self::TemporaryResources(_) | Self::WorkerStarvation(_) | Self::LogRate(_) => true,
            Self::RecentCompilations(_) => proof.compilation_admission().is_some(),
            Self::QueryCompilation(answer) => answer.matches_prerequisite(proof),
            Self::RelationalInputs(answer) => answer.matches_prerequisite(proof),
            Self::StatementDefinitions(answer) => answer.matches_prerequisite(proof),
            Self::CurrentExecutionProfile(answer) => {
                proof.execution().is_some_and(|execution| answer.matches_prerequisite(execution))
            }
            Self::OutputGrantRetention(answer) => {
                proof.output_wait_request().is_some_and(|request| answer.matches_request(request))
            }
        }
    }
}
