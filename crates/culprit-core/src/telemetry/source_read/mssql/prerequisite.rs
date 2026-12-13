use super::{
    CurrentExecutionPrerequisite, NativeQueryIdentity, TelemetryRecord, cleanup_attention,
    retains_query_compilation_record,
};
use crate::telemetry::mssql::worker_starvation;
use crate::telemetry::source_read::{basis_is_activity, basis_is_operational};
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, CompilationAdmissionReport, DiagnosticEpisode,
    DiagnosticOriginalCondition, DiagnosticReport, DiagnosticSignal, ExportedRecord, SourceReadExecutionScope,
    SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion,
};
use culprit_model::error::Result;
use culprit_model::i18n::Message;
use culprit_model::workload::StatementOrigin;
use culprit_model::{ActivityScopeBasis, NativeActivityIdentity, ObservationBounds};
use culprit_mssql::{
    plan_cache::runtime::CachedStatementContext,
    query_store::identity::{query_store_query_identity_is_complete, query_store_query_incarnation_key},
};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{ActivityCondition, ActivityWaitClass};
use culprit_protocol::{
    CollectionTarget, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity, TelemetryStream,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum MssqlPrerequisite {
    CompilationAdmission {
        report: Box<CompilationAdmissionReport>,
    },
    ObservedLogRateWait,
    ObservedCleanupBoundary {
        session: NativeActivityIdentity,
        transaction: NativeActivityIdentity,
    },
    ObservedQueryHistoryFailure {
        query: NativeQueryIdentity,
    },
    ObservedWorkerQueue,
    ObservedCurrentExecutionRequest(CurrentExecutionPrerequisite),
    ObservedClientOutputWait {
        request: Box<ActivityRequestFocus>,
    },
    ObservedCurrentRequestPlan {
        observation: Box<DiagnosticEvidenceRef>,
        context: Box<CachedStatementContext>,
        observed_from: String,
        observed_until: String,
    },
}

impl MssqlPrerequisite {
    pub(in crate::telemetry::source_read) fn is_valid_for(&self, question: MssqlQuestion) -> bool {
        match (self, question) {
            (Self::CompilationAdmission { report }, MssqlQuestion::CompilationHistory) => report.is_valid(),
            (Self::ObservedQueryHistoryFailure { query }, MssqlQuestion::CompilationHistory) => {
                query_store_query_identity_is_complete(query)
            }
            (Self::ObservedLogRateWait, MssqlQuestion::HyperscaleLogComponents) => true,
            (Self::ObservedWorkerQueue, MssqlQuestion::WorkerStarvation) => true,
            (Self::ObservedClientOutputWait { request }, MssqlQuestion::OutputGrantRetention) => {
                request.output_memory_wait().is_some()
            }
            (Self::ObservedCurrentExecutionRequest(proof), MssqlQuestion::CurrentExecutionProfile) => proof.is_valid(),
            (
                Self::ObservedCurrentRequestPlan { observation, context, observed_from, observed_until },
                MssqlQuestion::RelationalInputContext,
            ) => {
                observation.is_valid()
                    && matches!(&observation.native_key, NativeRecordIdentity::Operational { source, .. } if source == crate::source_id::MSSQL_CURRENT_REQUEST_WORK)
                    && observation.stream == TelemetryStream::OperationalSamples
                    && context.is_valid()
                    && context.identity.has_plan_handle()
                    && context.identity.has_sql_handle()
                    && context.origin == StatementOrigin::Application
                    && ObservationBounds::new(observed_from, observed_until).is_some()
            }
            (Self::ObservedCleanupBoundary { session, transaction }, MssqlQuestion::TemporarySpaceContributors) => {
                session.is_valid()
                    && transaction.is_valid()
                    && !session.generation.trim().is_empty()
                    && !transaction.generation.trim().is_empty()
            }
            _ => false,
        }
    }
}

impl DiagnosticEpisode {
    pub(in crate::telemetry::source_read) fn nominate_mssql_question(
        &self,
        selected: MssqlQuestion,
    ) -> Option<SourceReadFocus> {
        let (question, prerequisite) = match (&self.signal, &self.report) {
            (
                DiagnosticSignal::CompilationAdmission { .. },
                Some(DiagnosticReport::CompilationAdmission { report }),
            ) => (
                SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory),
                SourceReadPrerequisite::Mssql(MssqlPrerequisite::CompilationAdmission { report: report.clone() }),
            ),
            (
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::MssqlQueryHistory { query, .. },
                    ..
                },
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) => (
                SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory),
                SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedQueryHistoryFailure {
                    query: NativeQueryIdentity { query_id: query.id.clone(), qualifiers: query.qualifiers.clone() },
                }),
            ),
            (DiagnosticSignal::WorkerStarvation { .. }, None)
            | (
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::MssqlWorkerQueue, ..
                },
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) => (
                SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation),
                SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedWorkerQueue),
            ),
            (DiagnosticSignal::LogRateGovernance { .. }, None) => (
                SourceReadQuestion::Mssql(MssqlQuestion::HyperscaleLogComponents),
                SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedLogRateWait),
            ),
            (
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::MssqlCleanupBoundary { session, transaction },
                    ..
                },
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) => (
                SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors),
                SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCleanupBoundary {
                    session: session.clone(),
                    transaction: transaction.clone(),
                }),
            ),
            _ => return None,
        };
        if question != SourceReadQuestion::Mssql(selected) {
            return None;
        }
        Some(SourceReadFocus {
            question,
            prerequisite,
            target: self.scope.target.clone(),
            basis: Box::new(if selected == MssqlQuestion::TemporarySpaceContributors {
                self.latest.clone()
            } else {
                self.first.clone()
            }),
        })
    }
}

impl MssqlPrerequisite {
    pub(in crate::telemetry::source_read) fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        match self {
            Self::CompilationAdmission { report } => report.references().collect(),
            _ => self.observation().into_iter().collect(),
        }
    }
    pub(in crate::telemetry::source_read) fn observation(&self) -> Option<&DiagnosticEvidenceRef> {
        match self {
            Self::CompilationAdmission { report } => Some(&report.observation),
            Self::ObservedCurrentRequestPlan { observation, .. }
            | Self::ObservedCurrentExecutionRequest(CurrentExecutionPrerequisite { observation, .. }) => {
                Some(observation)
            }
            _ => None,
        }
    }
    pub(in crate::telemetry::source_read) fn compilation_admission(&self) -> Option<&CompilationAdmissionReport> {
        if let Self::CompilationAdmission { report } = self { Some(report) } else { None }
    }
    pub(in crate::telemetry::source_read) fn accepts_basis(
        &self,
        basis: &DiagnosticEvidenceRef,
        target: &CollectionTarget,
    ) -> bool {
        match self {
            Self::ObservedCurrentExecutionRequest(proof) => {
                proof.request.parent == *basis
                    && proof.request.target == *target
                    && proof.observation.capture != basis.capture
            }
            Self::ObservedClientOutputWait { request } => {
                target.engine() == crate::engines::admission_ids::MSSQL
                    && basis_is_activity(basis)
                    && request.parent == *basis
                    && request.target == *target
            }
            Self::ObservedQueryHistoryFailure { .. } => {
                basis.stream == TelemetryStream::QueryRuntime
                    && matches!(basis.native_key, NativeRecordIdentity::Runtime(_))
            }
            Self::ObservedWorkerQueue => basis_is_activity(basis) || basis_is_operational(basis),
            Self::ObservedCleanupBoundary { .. } => basis_is_operational(basis),
            _ => basis_is_activity(basis),
        }
    }
    pub(in crate::telemetry::source_read) fn retains_result_rows(&self) -> bool {
        match self {
            Self::CompilationAdmission { .. } | Self::ObservedLogRateWait => false,
            Self::ObservedCleanupBoundary { .. }
            | Self::ObservedQueryHistoryFailure { .. }
            | Self::ObservedWorkerQueue
            | Self::ObservedCurrentExecutionRequest(_)
            | Self::ObservedClientOutputWait { .. }
            | Self::ObservedCurrentRequestPlan { .. } => true,
        }
    }
    pub(in crate::telemetry::source_read) fn retains_result_record(&self, record: &TelemetryRecord) -> bool {
        match self {
            Self::ObservedQueryHistoryFailure { query } => retains_query_compilation_record(record, query),
            _ => self.retains_result_rows(),
        }
    }
    pub(in crate::telemetry::source_read) fn selects_result_rows(&self) -> bool {
        matches!(self, Self::ObservedQueryHistoryFailure { .. })
    }
    pub(in crate::telemetry::source_read) fn original_context(
        &self,
        source: &CollectionDescription,
    ) -> Result<NativeReadContext> {
        match self {
            Self::ObservedQueryHistoryFailure { .. } | Self::ObservedWorkerQueue => {
                SourceReadExecutionScope::context_from_source(source)
            }
            Self::ObservedCleanupBoundary { .. } => source.snapshot_read_context(),
            _ => source.activity_read_context(),
        }
    }
}

impl MssqlPrerequisite {
    pub(in crate::telemetry::source_read) fn matches_input<'a>(
        &self,
        focus: &SourceReadFocus,
        original_source: &CollectionDescription,
        original_row: &ExportedRecord,
        source: &CollectionDescription,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
    ) -> bool {
        let prerequisite = match self {
            Self::ObservedCurrentExecutionRequest(_) => {
                return focus.matches_execution_profile_input(original_source, original_row, source, rows);
            }
            Self::ObservedCurrentRequestPlan { .. } => {
                return focus.matches_current_plan_input(original_source, original_row, source, rows);
            }
            Self::CompilationAdmission { report } => report,
            _ => return false,
        };
        let (Ok(original), Some(result), TelemetryRecord::Activity(actor)) = (
            original_source.activity_read_context(),
            source.observation.focused_compilation_admission(),
            &original_row.record,
        ) else {
            return false;
        };
        let Ok(execution) = SourceReadExecutionScope::from_context(focus.question, &original) else { return false };
        let Some(statement) = &actor.statement_identity else { return false };
        let participant = &result.focus;
        let context = NativeReadContext {
            target: participant.target.clone(),
            partition: participant.partition.clone(),
            observed_from: participant.original_observed_at.clone(),
            observed_until: participant.original_observed_at.clone(),
            database_writable: participant.database_writable,
        };
        focus.matches_basis(original_source, original_row, &execution)
            && participant.source == original_source.source
            && original.partition.native_epoch() == Some(participant.epoch.as_str())
            && original
                .request_key(&actor.key, statement)
                .zip(context.request_key(&participant.original.key, &participant.statement_identity))
                .is_some_and(|(left, right)| left == right)
            && prerequisite.matches_input(source, rows)
    }
}

impl MssqlPrerequisite {
    pub(in crate::telemetry::source_read) fn original_policy_matches(
        &self,
        output_wait: impl FnOnce(&ActivityRequestFocus) -> bool,
    ) -> bool {
        match self {
            Self::ObservedClientOutputWait { request } => output_wait(request),
            _ => true,
        }
    }

    pub(in crate::telemetry::source_read) fn original_matches(
        &self,
        focus: &SourceReadFocus,
        source: &CollectionDescription,
        row: &TelemetryRecord,
    ) -> bool {
        match self {
            Self::ObservedQueryHistoryFailure { query } => {
                let Some(DiagnosticOriginalCondition::MssqlQueryHistory { query: original, .. }) =
                    DiagnosticOriginalCondition::from_record(source, row)
                else {
                    return false;
                };
                query_store_query_incarnation_key(query).is_ok_and(|key| {
                    query_store_query_incarnation_key(&NativeQueryIdentity {
                        query_id: original.id,
                        qualifiers: original.qualifiers,
                    })
                    .ok()
                    .as_ref()
                        == Some(&key)
                })
            }
            Self::ObservedWorkerQueue => worker_starvation::original_worker_queue_matches(source, row),
            Self::ObservedCurrentExecutionRequest(proof) => {
                matches!(row, TelemetryRecord::Activity(original) if original.as_ref() == &proof.request.original && proof.request.parent == *focus.basis)
            }
            Self::ObservedClientOutputWait { request } => {
                matches!(row, TelemetryRecord::Activity(original) if request.parent == *focus.basis && request.target == focus.target && request.matches_parent(source, original, &focus.basis))
            }
            Self::ObservedCurrentRequestPlan { .. } => {
                matches!(row, TelemetryRecord::Activity(original) if original.has_session_generation_authority_for_engine(&source.target.engine()) && original.scope == ActivityScopeBasis::RequestDatabase && original.key.request.is_some() && original.statement_identity.as_ref().is_some_and(|identity| culprit_mssql::request_work::decode_statement_identity(identity).is_some()))
            }
            Self::ObservedCleanupBoundary { session, transaction } => {
                matches!(DiagnosticOriginalCondition::from_record(source, row), Some(DiagnosticOriginalCondition::MssqlCleanupBoundary { session: actual_session, transaction: actual_transaction }) if session == &actual_session && transaction == &actual_transaction)
                    && cleanup_attention(row)
            }
            Self::CompilationAdmission { .. } => {
                original_wait_matches(source, row, ActivityWaitClass::CompilationAdmission)
            }
            Self::ObservedLogRateWait => original_wait_matches(source, row, ActivityWaitClass::LogRateGovernance),
        }
    }
}

fn original_wait_matches(source: &CollectionDescription, row: &TelemetryRecord, class: ActivityWaitClass) -> bool {
    matches!(row, TelemetryRecord::Activity(original) if original.has_session_generation_authority_for_engine(&source.target.engine())
        && original.scope == ActivityScopeBasis::RequestDatabase
        && original.wait.as_ref().is_some_and(|wait| wait.class == Some(class)))
}

impl MssqlPrerequisite {
    pub(in crate::telemetry::source_read) fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        match (&episode.signal, self, &episode.report) {
            (
                DiagnosticSignal::CompilationAdmission { .. },
                Self::CompilationAdmission { report },
                Some(DiagnosticReport::CompilationAdmission { report: original }),
            ) => report == original,
            (
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::MssqlQueryHistory { query: original, .. },
                    ..
                },
                Self::ObservedQueryHistoryFailure { query },
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) => query.native() == *original,
            (DiagnosticSignal::LogRateGovernance { .. }, Self::ObservedLogRateWait, None) => true,
            (DiagnosticSignal::WorkerStarvation { .. }, Self::ObservedWorkerQueue, None) => true,
            (
                DiagnosticSignal::ClientResultOutput { key, statement_identity: Some(statement) },
                Self::ObservedClientOutputWait { request },
                None,
            ) => request.original.key == *key && request.statement_identity == *statement,
            (
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::MssqlWorkerQueue, ..
                },
                Self::ObservedWorkerQueue,
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) => true,
            (
                DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. },
                Self::ObservedCurrentRequestPlan { observation, .. },
                Some(DiagnosticReport::CurrentRequestWork { observation: actual }),
            ) => observation.as_ref() == actual,
            (
                DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. },
                Self::ObservedCurrentExecutionRequest(CurrentExecutionPrerequisite { observation, .. }),
                Some(DiagnosticReport::CurrentRequestWork { observation: actual }),
            ) => observation.as_ref() == actual,
            (
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::MssqlCleanupBoundary { session, transaction },
                    ..
                },
                Self::ObservedCleanupBoundary { session: expected_session, transaction: expected_transaction },
                Some(DiagnosticReport::OriginalObservation { .. }),
            ) => session == expected_session && transaction == expected_transaction,
            _ => false,
        }
    }
}

impl MssqlPrerequisite {
    pub(in crate::telemetry::source_read) fn basis_matches_episode(
        &self,
        basis: &DiagnosticEvidenceRef,
        episode: &DiagnosticEpisode,
    ) -> bool {
        match self {
            Self::ObservedCleanupBoundary { .. } | Self::ObservedCurrentRequestPlan { .. } => {
                basis.source_scope_id == episode.first.source_scope_id && basis.native_key == episode.first.native_key
            }
            Self::ObservedCurrentExecutionRequest(proof) => {
                basis == &proof.request.parent && episode.matches_recorded_request_origin(&proof.request)
            }
            _ => basis == &episode.first,
        }
    }
}

impl MssqlPrerequisite {
    pub(in crate::telemetry::source_read) fn requires_latest_original(&self) -> bool {
        matches!(self, Self::ObservedCleanupBoundary { .. })
    }
}

impl DiagnosticEpisode {
    pub(in crate::telemetry::source_read) fn nominate_mssql_followup(
        &self,
        question: MssqlQuestion,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<SourceReadFocus>> {
        match question {
            MssqlQuestion::OutputGrantRetention => SourceReadFocus::from_output_activity(self, source, reference, row),
            MssqlQuestion::RelationalInputContext => SourceReadFocus::from_current_work(self, source, reference, row),
            MssqlQuestion::CurrentExecutionProfile => {
                SourceReadFocus::from_current_execution_work(self, source, reference, row)
            }
            MssqlQuestion::CompilationHistory
            | MssqlQuestion::HyperscaleLogComponents
            | MssqlQuestion::TemporarySpaceContributors
            | MssqlQuestion::WorkerStarvation => Ok(None),
        }
    }
}

impl MssqlPrerequisite {
    pub(crate) fn append_history(&self, reasons: &mut Vec<Message>) {
        if matches!(self, Self::ObservedQueryHistoryFailure { .. }) {
            reasons.push(culprit_mssql::incident_history::compilation_prerequisite());
        }
    }
}
