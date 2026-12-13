use super::{
    CurrentExecutionProfileAnswer, MssqlPrerequisite, OutputGrantRetentionAnswer, RelationalInputAnswer,
    WorkerStarvationAnswer,
};
use crate::telemetry::source_read::answer::SourceReadOriginals;
use crate::telemetry::source_read::invalid;
use crate::telemetry::{DiagnosticEpisode, SourceReadFocus, SourceReadPrerequisite};
use culprit_model::error::Result;
use culprit_model::i18n::Message;
use culprit_mssql::source_read::{query_compilation::QueryCompilationAnswer, temporary::TemporaryResourceAnswer};
use culprit_mssql_portable::capture::MssqlQuestion;

native_answers!(MssqlAnswer, MssqlQuestion,
    TemporaryResources(TemporaryResourceAnswer) => TemporarySpaceContributors,
    QueryCompilation(QueryCompilationAnswer) => CompilationHistory,
    WorkerStarvation(WorkerStarvationAnswer) => WorkerStarvation,
    RelationalInputs(RelationalInputAnswer) => RelationalInputContext,
    CurrentExecutionProfile(CurrentExecutionProfileAnswer) => CurrentExecutionProfile,
    OutputGrantRetention(OutputGrantRetentionAnswer) => OutputGrantRetention,
);

impl MssqlAnswer {
    pub(in crate::telemetry::source_read) fn matches_participant(&self, focus: &SourceReadFocus) -> bool {
        match self {
            Self::TemporaryResources(_) => true,
            Self::QueryCompilation(_) => true,
            Self::WorkerStarvation(_) => true,
            Self::RelationalInputs(answer) => answer.matches_prerequisite(&focus.prerequisite),
            Self::CurrentExecutionProfile(answer) => answer.matches_prerequisite(&focus.prerequisite),
            Self::OutputGrantRetention(answer) => answer.matches_prerequisite(&focus.prerequisite),
        }
    }
}

impl DiagnosticEpisode {
    pub(in crate::telemetry::source_read) fn complete_mssql_question(
        &self,
        question: MssqlQuestion,
        focus: &SourceReadFocus,
        originals: &SourceReadOriginals<'_>,
    ) -> Result<DiagnosticEpisode> {
        match question {
            MssqlQuestion::TemporarySpaceContributors => self.complete_temporary_resource_read(
                originals.intent,
                originals.original_source,
                originals.original,
                originals.source,
                originals.capture,
                originals.rows,
            ),
            MssqlQuestion::CompilationHistory
                if matches!(
                    focus.prerequisite,
                    SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedQueryHistoryFailure { .. })
                ) =>
            {
                self.complete_query_compilation_read(
                    originals.intent,
                    originals.original_source,
                    originals.original,
                    originals.source,
                    originals.capture,
                    originals.rows,
                )
            }
            MssqlQuestion::WorkerStarvation => self.complete_worker_starvation_read(
                originals.intent,
                originals.original_source,
                originals.original,
                originals.source,
                originals.capture,
                originals.rows,
            ),
            MssqlQuestion::RelationalInputContext => self.complete_relational_input_read(
                originals.intent,
                originals.original_source,
                originals.original,
                originals.source,
                originals.capture,
                originals.rows,
            ),
            MssqlQuestion::CurrentExecutionProfile => self.complete_current_execution_profile_read(
                originals.intent,
                originals.original_source,
                originals.original,
                originals.source,
                originals.capture,
                originals.rows,
            ),
            MssqlQuestion::OutputGrantRetention => self.complete_output_grant_read(
                originals.intent,
                originals.original_source,
                originals.original,
                originals.source,
                originals.capture,
                originals.rows,
            ),
            MssqlQuestion::CompilationHistory | MssqlQuestion::HyperscaleLogComponents if originals.rows.is_empty() => {
                self.complete_source_read(originals.intent, originals.source, originals.capture)
            }
            MssqlQuestion::CompilationHistory | MssqlQuestion::HyperscaleLogComponents => {
                Err(culprit_model::locate_error!(invalid()))
            }
        }
    }
}

impl MssqlAnswer {
    pub(crate) fn history_next_step(&self) -> Option<Message> {
        matches!(self, Self::TemporaryResources(_)).then(culprit_mssql::incident_history::temporary_resource_followup)
    }
}
