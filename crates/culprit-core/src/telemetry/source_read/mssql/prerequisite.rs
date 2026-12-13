//! Match SQL Server prerequisites to the host's authenticated episode and record variants.
use super::{CurrentExecutionPrerequisite, MssqlPrerequisite, NativeQueryIdentity, TelemetryRecord, cleanup_attention};
use crate::telemetry::MssqlDiagnosticSignal;
use crate::telemetry::mssql::worker_starvation;
use crate::telemetry::{
    CollectionDescription, DiagnosticEpisode, DiagnosticOriginalCondition, DiagnosticReport, DiagnosticSignal,
    ExportedRecord, NativeDiagnosticReport, SourceReadExecutionScope, SourceReadFocus, SourceReadPrerequisite,
    SourceReadQuestion,
};
use culprit_model::error::Result;
use culprit_mssql::diagnostic_signal::original::MssqlOriginalCondition;
use culprit_mssql::query_store::identity::same_query_incarnation;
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
        let prerequisite = match (&self.signal, &self.report) {
            (
                DiagnosticSignal::Mssql(MssqlDiagnosticSignal::CompilationAdmission { .. }),
                Some(DiagnosticReport::Native(NativeDiagnosticReport::CompilationAdmission { report })),
            ) => MssqlPrerequisite::CompilationAdmission { report: report.clone() },
            (
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::Mssql(MssqlOriginalCondition::QueryHistory { query, .. }),
                    ..
                },
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) => MssqlPrerequisite::ObservedQueryHistoryFailure {
                query: NativeQueryIdentity { query_id: query.id.clone(), qualifiers: query.qualifiers.clone() },
            },
            (DiagnosticSignal::Mssql(MssqlDiagnosticSignal::WorkerStarvation { .. }), None)
            | (
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::Mssql(MssqlOriginalCondition::WorkerQueue),
                    ..
                },
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) => MssqlPrerequisite::ObservedWorkerQueue,
            (DiagnosticSignal::Mssql(MssqlDiagnosticSignal::LogRateGovernance { .. }), None) => {
                MssqlPrerequisite::ObservedLogRateWait
            }
            (
                DiagnosticSignal::OriginalObservation {
                    condition:
                        DiagnosticOriginalCondition::Mssql(MssqlOriginalCondition::CleanupBoundary { session, transaction }),
                    ..
                },
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) => MssqlPrerequisite::ObservedCleanupBoundary {
                session: session.clone(),
                transaction: transaction.clone(),
            },
            _ => return None,
        };
        if prerequisite.question() != selected {
            return None;
        }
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

    pub(in crate::telemetry::source_read) fn matches_mssql_prerequisite(
        &self,
        prerequisite: &MssqlPrerequisite,
    ) -> bool {
        match (&self.signal, prerequisite, &self.report) {
            (
                DiagnosticSignal::Mssql(MssqlDiagnosticSignal::CompilationAdmission { .. }),
                MssqlPrerequisite::CompilationAdmission { report },
                Some(DiagnosticReport::Native(NativeDiagnosticReport::CompilationAdmission { report: original })),
            ) => report == original,
            (
                DiagnosticSignal::OriginalObservation {
                    condition:
                        DiagnosticOriginalCondition::Mssql(MssqlOriginalCondition::QueryHistory { query: original, .. }),
                    ..
                },
                MssqlPrerequisite::ObservedQueryHistoryFailure { query },
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) => query.native() == *original,
            (
                DiagnosticSignal::Mssql(MssqlDiagnosticSignal::LogRateGovernance { .. }),
                MssqlPrerequisite::ObservedLogRateWait,
                None,
            ) => true,
            (
                DiagnosticSignal::Mssql(MssqlDiagnosticSignal::WorkerStarvation { .. }),
                MssqlPrerequisite::ObservedWorkerQueue,
                None,
            ) => true,
            (
                DiagnosticSignal::ClientResultOutput { key, statement_identity: Some(statement) },
                MssqlPrerequisite::ObservedClientOutputWait { request },
                None,
            ) => request.original.key == *key && request.statement_identity == *statement,
            (
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::Mssql(MssqlOriginalCondition::WorkerQueue),
                    ..
                },
                MssqlPrerequisite::ObservedWorkerQueue,
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) => true,
            (
                DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. },
                MssqlPrerequisite::ObservedCurrentRequestPlan { observation, .. },
                Some(DiagnosticReport::CurrentRequestWork { observation: actual }),
            ) => observation.as_ref() == actual,
            (
                DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. },
                MssqlPrerequisite::ObservedCurrentExecutionRequest(CurrentExecutionPrerequisite {
                    observation, ..
                }),
                Some(DiagnosticReport::CurrentRequestWork { observation: actual }),
            ) => observation.as_ref() == actual,
            (
                DiagnosticSignal::OriginalObservation {
                    condition:
                        DiagnosticOriginalCondition::Mssql(MssqlOriginalCondition::CleanupBoundary { session, transaction }),
                    ..
                },
                MssqlPrerequisite::ObservedCleanupBoundary {
                    session: expected_session,
                    transaction: expected_transaction,
                },
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) => session == expected_session && transaction == expected_transaction,
            _ => false,
        }
    }

    pub(in crate::telemetry::source_read) fn matches_mssql_basis(
        &self,
        basis: &DiagnosticEvidenceRef,
        prerequisite: &MssqlPrerequisite,
    ) -> bool {
        match prerequisite {
            MssqlPrerequisite::ObservedCleanupBoundary { .. }
            | MssqlPrerequisite::ObservedCurrentRequestPlan { .. } => {
                basis.source_scope_id == self.first.source_scope_id && basis.native_key == self.first.native_key
            }
            MssqlPrerequisite::ObservedCurrentExecutionRequest(proof) => {
                basis == &proof.request.parent && self.matches_recorded_request_origin(&proof.request)
            }
            _ => basis == &self.first,
        }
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
        let Some(statement) = &actor.statement_identity else { return false };
        let participant = &result.focus;
        let context = NativeReadContext {
            target: participant.target.clone(),
            partition: participant.partition.clone(),
            observed_from: participant.original_observed_at.clone(),
            observed_until: participant.original_observed_at.clone(),
            database_writable: participant.database_writable,
        };
        self.matches_basis(original_source, original_row, &execution)
            && participant.source == original_source.source
            && original.partition.native_epoch() == Some(participant.epoch.as_str())
            && original
                .request_key(&actor.key, statement)
                .zip(context.request_key(&participant.original.key, &participant.statement_identity))
                .is_some_and(|(left, right)| left == right)
            && result.matches_report(prerequisite, rows)
    }

    pub(in crate::telemetry::source_read) fn matches_mssql_original(
        &self,
        prerequisite: &MssqlPrerequisite,
        source: &CollectionDescription,
        row: &TelemetryRecord,
    ) -> bool {
        match prerequisite {
            MssqlPrerequisite::ObservedQueryHistoryFailure { query } => {
                let Some(DiagnosticOriginalCondition::Mssql(MssqlOriginalCondition::QueryHistory {
                    query: original,
                    ..
                })) = DiagnosticOriginalCondition::from_record(source, row)
                else {
                    return false;
                };
                same_query_incarnation(
                    query,
                    &NativeQueryIdentity { query_id: original.id, qualifiers: original.qualifiers },
                )
            }
            MssqlPrerequisite::ObservedWorkerQueue => worker_starvation::original_worker_queue_matches(source, row),
            MssqlPrerequisite::ObservedCleanupBoundary { session, transaction } => {
                matches!(DiagnosticOriginalCondition::from_record(source, row), Some(DiagnosticOriginalCondition::Mssql(MssqlOriginalCondition::CleanupBoundary { session: actual_session, transaction: actual_transaction })) if session == &actual_session && transaction == &actual_transaction)
                    && cleanup_attention(row)
            }
            MssqlPrerequisite::ObservedCurrentExecutionRequest(_)
            | MssqlPrerequisite::ObservedClientOutputWait { .. }
            | MssqlPrerequisite::ObservedCurrentRequestPlan { .. }
            | MssqlPrerequisite::CompilationAdmission { .. }
            | MssqlPrerequisite::ObservedLogRateWait => {
                matches!(row, TelemetryRecord::Activity(original) if prerequisite.matches_activity(source, original, &self.target, &self.basis))
            }
        }
    }
}
