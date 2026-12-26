//! Match SQL Server prerequisites to the host's authenticated episode and record variants.
use super::{MssqlPrerequisite, TelemetryRecord, current_work::names_work};
use crate::telemetry::{
    CollectionDescription, DiagnosticEpisode, DiagnosticOriginalCondition, DiagnosticOriginalRow, DiagnosticReport,
    DiagnosticSignal, DiagnosticSourceKind, EngineCondition, EngineDiagnosis, EngineSignal, SourceReadExecutionScope,
    SourceReadPrerequisite, SourceReadQuestion, diagnostic_original_source_kind,
};
use culprit_model::error::Result;
use culprit_mssql::diagnostic_report::MssqlDiagnosticReport;
use culprit_mssql::{query_store::failure, source_read::prerequisite::selection::ReadTrigger};
use culprit_protocol::{
    ActivityCondition, CollectionTarget, DiagnosticEvidenceRef, NativeReadContext, QueryIdGeneration,
};

impl SourceReadPrerequisite {
    pub fn compilation_admission(&self) -> Option<&DiagnosticEvidenceRef> {
        if let Self::Mssql(proof) = self { proof.compilation_admission() } else { None }
    }
}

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
    pub(super) fn mssql_read_trigger(&self) -> Option<ReadTrigger<'_>> {
        match (&self.signal, &self.report) {
            (DiagnosticSignal::Engine(EngineSignal::Mssql(wait)), None) => ReadTrigger::from_wait(wait, None),
            (
                DiagnosticSignal::Engine(EngineSignal::Mssql(wait)),
                Some(DiagnosticReport::Native(EngineDiagnosis::Mssql(MssqlDiagnosticReport::CompilationAdmission {
                    report,
                }))),
            ) => ReadTrigger::from_wait(wait, Some(report)),
            (
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::Engine(EngineCondition::Mssql(condition)),
                    ..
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
            // Other engines have this wait too, and only SQL Server's has a question about memory.
            (DiagnosticSignal::ClientResultOutput { key, statement_identity: Some(statement) }, None)
                if self.scope.target.engine() == culprit_mssql::ID =>
            {
                Some(ReadTrigger::ClientOutput { key, statement })
            }
            (
                DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. },
                Some(DiagnosticReport::CurrentRequestWork { observation }),
            ) => Some(ReadTrigger::CurrentWork(observation)),
            _ => None,
        }
    }
}

impl CollectionDescription {
    pub(super) fn has_mssql_input(
        &self,
        proof: &MssqlPrerequisite,
        (basis, original_source, original): (&DiagnosticEvidenceRef, &CollectionDescription, &TelemetryRecord),
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> bool {
        let TelemetryRecord::Activity(actor) = original else { return false };
        let observation = match proof {
            MssqlPrerequisite::ObservedCurrentExecutionRequest(_)
            | MssqlPrerequisite::ObservedCurrentRequestPlan { .. } => {
                let ([row], Some(request)) = (rows, self.focus()) else { return false };
                return request.matches_parent(original_source, actor, basis) && names_work(proof, self, row);
            }
            MssqlPrerequisite::CompilationAdmission { observation } => observation,
            _ => return false,
        };
        let (Ok(context), Some(result)) =
            (original_source.activity_read_context(), self.focused_compilation_admission())
        else {
            return false;
        };
        SourceReadExecutionScope::from_context(SourceReadQuestion::Mssql(proof.question()), &context).is_ok()
            && result.matches_original_request(&original_source.source, &context, actor)
            && self
                .compiler_report(&observation.capture_ref(), rows)
                .is_some_and(|report| report.observation == **observation)
    }

    pub(super) fn has_mssql_original(
        &self,
        proof: &MssqlPrerequisite,
        (basis, target): (&DiagnosticEvidenceRef, &CollectionTarget),
        record: &TelemetryRecord,
    ) -> bool {
        if let TelemetryRecord::Activity(original) = record {
            return proof.matches_activity(self, original, target, basis);
        }
        if let TelemetryRecord::QueryRuntime(runs) = record {
            let is_history = diagnostic_original_source_kind(self) == Some(DiagnosticSourceKind::QueryHistory);
            let failure = failure::from_runtime(&self.target.engine(), &self.source, runs);
            return is_history && failure.is_some_and(|failure| proof.matches_failure(&failure));
        }
        let Some(DiagnosticOriginalCondition::Engine(EngineCondition::Mssql(condition))) =
            DiagnosticOriginalCondition::from_record(self, record)
        else {
            return false;
        };
        proof.matches_original_condition(&condition, record.cleanup_boundary())
    }
}
