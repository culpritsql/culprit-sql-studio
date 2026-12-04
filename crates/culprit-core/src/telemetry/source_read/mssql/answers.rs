use super::*;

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

impl MssqlQuestion {
    pub(in crate::telemetry::source_read) fn complete(
        self,
        episode: &DiagnosticEpisode,
        focus: &SourceReadFocus,
        originals: &SourceReadOriginals<'_>,
    ) -> Result<DiagnosticEpisode> {
        match self {
            Self::TemporarySpaceContributors => episode.complete_temporary_resource_read(
                originals.intent,
                originals.original_source,
                originals.original,
                originals.source,
                originals.capture,
                originals.rows,
            ),
            Self::CompilationHistory
                if matches!(
                    focus.prerequisite,
                    SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedQueryHistoryFailure { .. })
                ) =>
            {
                episode.complete_query_compilation_read(
                    originals.intent,
                    originals.original_source,
                    originals.original,
                    originals.source,
                    originals.capture,
                    originals.rows,
                )
            }
            Self::WorkerStarvation => episode.complete_worker_starvation_read(
                originals.intent,
                originals.original_source,
                originals.original,
                originals.source,
                originals.capture,
                originals.rows,
            ),
            Self::RelationalInputContext => episode.complete_relational_input_read(
                originals.intent,
                originals.original_source,
                originals.original,
                originals.source,
                originals.capture,
                originals.rows,
            ),
            Self::CurrentExecutionProfile => episode.complete_current_execution_profile_read(
                originals.intent,
                originals.original_source,
                originals.original,
                originals.source,
                originals.capture,
                originals.rows,
            ),
            Self::OutputGrantRetention => episode.complete_output_grant_read(
                originals.intent,
                originals.original_source,
                originals.original,
                originals.source,
                originals.capture,
                originals.rows,
            ),
            Self::CompilationHistory | Self::HyperscaleLogComponents if originals.rows.is_empty() => {
                episode.complete_source_read(originals.intent, originals.source, originals.capture)
            }
            Self::CompilationHistory | Self::HyperscaleLogComponents => Err(crate::locate_error!(invalid())),
        }
    }
}

#[cfg(feature = "telemetry")]
impl MssqlAnswer {
    pub(crate) fn history_next_step(&self) -> Option<String> {
        matches!(self, Self::TemporaryResources(_)).then(culprit_mssql::incident_history::temporary_resource_followup)
    }
}

#[cfg(feature = "telemetry")]
impl MssqlQuestion {
    pub(crate) fn history_reuse(self) -> Option<(String, [String; 2])> {
        (self == Self::CurrentExecutionProfile).then(culprit_mssql::incident_history::reused_execution_profile)
    }
}
