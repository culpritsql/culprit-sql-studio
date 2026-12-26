//! Match SQL Server prerequisites to the host's authenticated episode and record variants.
use super::{MssqlPrerequisite, TelemetryRecord};
use crate::telemetry::{
    CollectionDescription, DiagnosticEpisode, DiagnosticOriginalCondition, DiagnosticReport, DiagnosticSignal,
    DiagnosticSourceKind, EngineSignal, ExportedRecord, NativeDiagnosticReport, SourceReadExecutionScope,
    SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion, diagnostic_original_source_kind,
};
use culprit_model::error::Result;
use culprit_mssql::{query_store::failure, source_read::prerequisite::selection::ReadTrigger};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{ActivityCondition, NativeReadContext, QueryIdGeneration};

impl CollectionDescription {
    pub(in crate::telemetry::source_read) fn mssql_prerequisite_context(
        &self,
        prerequisite: &MssqlPrerequisite,
    ) -> Result<NativeReadContext> {
        match prerequisite {
            MssqlPrerequisite::ObservedQueryHistoryFailure { .. }
            | MssqlPrerequisite::ObservedWorkerQueue
            | MssqlPrerequisite::ObservedStatements { .. } => self.source_read_context(),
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

    pub(in crate::telemetry::source_read) fn mssql_read_trigger(&self) -> Option<ReadTrigger<'_>> {
        match (&self.signal, &self.report) {
            (DiagnosticSignal::Engine(EngineSignal::Mssql(wait)), None) => ReadTrigger::from_wait(wait, None),
            (
                DiagnosticSignal::Engine(EngineSignal::Mssql(wait)),
                Some(DiagnosticReport::Native(NativeDiagnosticReport::CompilationAdmission { report })),
            ) => ReadTrigger::from_wait(wait, Some(report)),
            (
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::Mssql(condition), ..
                },
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) => ReadTrigger::from_original(condition),
            (
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::HeavyStatement { opened },
                    ..
                },
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) if opened.is_about_failures() => Some(ReadTrigger::History {
                query: opened.queries.first()?,
                query_ids: QueryIdGeneration::of_scope(&self.scope),
            }),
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
    pub(in crate::telemetry::source_read) fn matches_mssql_input(
        &self,
        prerequisite: &MssqlPrerequisite,
        original_source: &CollectionDescription,
        original_row: &ExportedRecord,
        source: &CollectionDescription,
        rows: &[crate::telemetry::DiagnosticOriginalRow<'_>],
    ) -> bool {
        let prerequisite = match prerequisite {
            MssqlPrerequisite::ObservedCurrentExecutionRequest(_)
            | MssqlPrerequisite::ObservedCurrentRequestPlan { .. } => {
                return self.matches_current_work_input(original_source, original_row, source, rows);
            }
            MssqlPrerequisite::CompilationAdmission { observation } => observation,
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
            && source
                .compiler_report(&prerequisite.capture_ref(), rows)
                .is_some_and(|report| report.observation == **prerequisite)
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
        if let TelemetryRecord::QueryRuntime(runs) = row {
            let is_history = diagnostic_original_source_kind(source) == Some(DiagnosticSourceKind::QueryHistory);
            let failure = failure::from_runtime(&source.target.engine(), &source.source, runs);
            return is_history && failure.is_some_and(|failure| prerequisite.matches_failure(&failure));
        }
        let Some(DiagnosticOriginalCondition::Mssql(condition)) = DiagnosticOriginalCondition::from_record(source, row)
        else {
            return false;
        };
        prerequisite.matches_original_condition(&condition, row.cleanup_boundary())
    }
}
