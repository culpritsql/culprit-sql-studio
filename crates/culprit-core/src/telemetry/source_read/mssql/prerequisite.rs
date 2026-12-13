//! Match SQL Server prerequisites to the host's authenticated episode and record variants.
use super::{MssqlPrerequisite, TelemetryRecord};
use crate::telemetry::{
    CollectionDescription, DiagnosticEpisode, DiagnosticOriginalCondition, DiagnosticReport, DiagnosticSignal,
    ExportedRecord, NativeDiagnosticReport, SourceReadExecutionScope, SourceReadFocus, SourceReadPrerequisite,
    SourceReadQuestion,
};
use culprit_model::error::Result;
use culprit_mssql::source_read::prerequisite::selection::ReadTrigger;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{ActivityCondition, DiagnosticEvidenceRef, NativeReadContext};

impl CollectionDescription {
    pub(in crate::telemetry::source_read) fn mssql_prerequisite_context(
        &self,
        prerequisite: &MssqlPrerequisite,
    ) -> Result<NativeReadContext> {
        match prerequisite {
            MssqlPrerequisite::ObservedQueryHistoryFailure { .. } | MssqlPrerequisite::ObservedWorkerQueue => {
                SourceReadExecutionScope::context_from_source(self)
            }
            MssqlPrerequisite::ObservedCleanupBoundary { .. } => self.snapshot_read_context(),
            _ => self.activity_read_context(),
        }
    }
}

impl DiagnosticEpisode {
    pub(in crate::telemetry::source_read) fn nominate_mssql_question(
        &self,
        selected: MssqlQuestion,
    ) -> Option<SourceReadFocus> {
        let prerequisite = self.mssql_read_trigger()?.nominate(selected)?;
        Some(SourceReadFocus {
            question: SourceReadQuestion::Mssql(selected),
            target: self.scope.target.clone(),
            basis: Box::new(if prerequisite.requires_latest_original() {
                self.latest.clone()
            } else {
                self.first.clone()
            }),
            prerequisite: SourceReadPrerequisite::Mssql(prerequisite),
        })
    }

    pub(in crate::telemetry::source_read) fn nominate_mssql_followup(
        &self,
        question: MssqlQuestion,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<SourceReadFocus>> {
        match question {
            MssqlQuestion::OutputGrantRetention => SourceReadFocus::from_output_activity(self, source, reference, row),
            MssqlQuestion::RelationalInputContext | MssqlQuestion::CurrentExecutionProfile => {
                SourceReadFocus::from_current_work(question, self, source, reference, row)
            }
            MssqlQuestion::CompilationHistory
            | MssqlQuestion::HyperscaleLogComponents
            | MssqlQuestion::TemporarySpaceContributors
            | MssqlQuestion::WorkerStarvation => Ok(None),
        }
    }

    pub(super) fn mssql_read_trigger(&self) -> Option<ReadTrigger<'_>> {
        match (&self.signal, &self.report) {
            (DiagnosticSignal::Mssql(wait), None) => ReadTrigger::from_wait(wait, None),
            (
                DiagnosticSignal::Mssql(wait),
                Some(DiagnosticReport::Native(NativeDiagnosticReport::CompilationAdmission { report })),
            ) => ReadTrigger::from_wait(wait, Some(report)),
            (
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::Mssql(condition), ..
                },
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) => ReadTrigger::from_original(condition),
            (DiagnosticSignal::ClientResultOutput { key, statement_identity: Some(statement) }, None) => {
                self.output_grant_question()?;
                Some(ReadTrigger::ClientOutput { key, statement })
            }
            (
                DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. },
                Some(DiagnosticReport::CurrentRequestWork { observation }),
            ) => Some(ReadTrigger::CurrentWork(observation)),
            _ => None,
        }
    }

    pub(in crate::telemetry::source_read) fn matches_mssql_prerequisite(
        &self,
        prerequisite: &MssqlPrerequisite,
    ) -> bool {
        self.mssql_read_trigger().is_some_and(|trigger| trigger.accepts(prerequisite))
    }
}

impl SourceReadFocus {
    pub(in crate::telemetry::source_read) fn matches_mssql_input<'a>(
        &self,
        prerequisite: &MssqlPrerequisite,
        original_source: &CollectionDescription,
        original_row: &ExportedRecord,
        source: &CollectionDescription,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
    ) -> bool {
        let prerequisite = match prerequisite {
            MssqlPrerequisite::ObservedCurrentExecutionRequest(_)
            | MssqlPrerequisite::ObservedCurrentRequestPlan { .. } => {
                return self.matches_current_work_input(original_source, original_row, source, rows);
            }
            MssqlPrerequisite::CompilationAdmission { report } => report,
            _ => return false,
        };
        let (Ok(original), Some(result), TelemetryRecord::Activity(actor)) =
            (original_source.activity_read_context(), source.focused_compilation_admission(), &original_row.record)
        else {
            return false;
        };
        let Ok(execution) = SourceReadExecutionScope::from_context(self.question, &original) else { return false };
        self.matches_basis(original_source, original_row, &execution)
            && result.matches_original_request(&original_source.source, &original, actor)
            && result.matches_report(prerequisite, rows)
    }

    pub(in crate::telemetry::source_read) fn matches_mssql_original(
        &self,
        prerequisite: &MssqlPrerequisite,
        source: &CollectionDescription,
        row: &TelemetryRecord,
    ) -> bool {
        if let TelemetryRecord::Activity(original) = row {
            return prerequisite.matches_activity(source, original, &self.target, &self.basis);
        }
        let Some(DiagnosticOriginalCondition::Mssql(condition)) = DiagnosticOriginalCondition::from_record(source, row)
        else {
            return false;
        };
        prerequisite.matches_original_condition(condition, row.cleanup_boundary())
    }
}
