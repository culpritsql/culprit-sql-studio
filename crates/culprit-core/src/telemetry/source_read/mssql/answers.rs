use crate::telemetry::source_read::invalid;
use crate::telemetry::{CollectionDescription, ExportedRecord, SourceReadFocus, SourceReadPrerequisite};
use culprit_model::i18n::Message;
use culprit_model::{Result, locate_error};
use culprit_mssql::source_read::execution_profile::CurrentExecutionProfileAnswer;
use culprit_mssql::source_read::output_grant::OutputGrantRetentionAnswer;
use culprit_mssql::source_read::relational_input::RelationalInputAnswer;
use culprit_mssql::source_read::workers::WorkerStarvationAnswer;
use culprit_mssql::source_read::{query_compilation::QueryCompilationAnswer, temporary::TemporaryResourceAnswer};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::DiagnosticEvidenceRef;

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

    /// The caller has checked the exact response header and coverage against the
    /// focus. Check what that response proves even if the trigger is unavailable.
    /// The original basis is carried through unchanged, never reissued.
    pub(crate) fn verify_reopened_selection(
        &self,
        focus: &SourceReadFocus,
        source: &CollectionDescription,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
        complete: bool,
    ) -> Result<()> {
        let response = focus.response_rows(self.original().1.clone(), source, self.result(), rows, complete)?;
        let matches = match self {
            Self::QueryCompilation(answer) => {
                return answer.verify_selection(response.rows.declared(), complete, response.compilation_candidates());
            }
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
