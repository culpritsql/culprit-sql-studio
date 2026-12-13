//! Attach the owner's interpretation to the concrete native read.
use super::{MssqlFact, ReadableSecondaryRecoveryAnswer, ReadableSecondaryRecoveryReport};
use culprit_model::i18n::ReportText;
use culprit_model::{error_detail::CollectionStop, identity::BlockingRequestState};
use culprit_mssql::request_work::original::MssqlCurrentRequestPlan;

pub(crate) trait MssqlReportFact {
    fn native_failure_descriptor(&self)
    -> Option<crate::analysis::views::native_failures::NativeFailureDescriptor<'_>>;
    fn request_work_entry(
        &self,
    ) -> culprit_model::Result<culprit_protocol::reports::current_request_work_report::CurrentRequestWorkEntry>;
    fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)>;
    fn cleanup_observation(&self) -> Option<crate::facts::CleanupObservation<'_>>;
    fn commit_observation(
        &self,
        original: culprit_protocol::reports::commit_pipeline::CommitPipelineOriginal,
    ) -> Option<crate::CommitPipelineFact>;
    fn commit_context_summary(&self) -> Option<ReportText>;
    fn log_file_reset(&self) -> Option<&culprit_model::time::ResetMarker>;
    fn secondary_recovery_context(
        &self,
        answer: &ReadableSecondaryRecoveryAnswer,
        report: &mut ReadableSecondaryRecoveryReport,
    ) -> culprit_model::Result<BlockingRequestState>;
}

impl MssqlReportFact for MssqlFact {
    fn native_failure_descriptor(
        &self,
    ) -> Option<crate::analysis::views::native_failures::NativeFailureDescriptor<'_>> {
        use crate::analysis::views::native_failures::{NativeFailureDescriptor, explanation_entry};
        let Self::ExtendedEvents(evidence) = self else { return None };
        Some(NativeFailureDescriptor {
            source: &evidence.source,
            has_resource: evidence.resource.is_some(),
            is_valid: evidence.is_valid(),
            engine_limitations: culprit_mssql::native_failures::limitations(
                !evidence.observations.is_empty(),
                evidence.observations.iter().any(|row| row.timestamp_utc.is_none()),
            ),
            entries: evidence
                .observations
                .iter()
                .map(|row| {
                    let (title, explanation, investigation) = culprit_mssql::native_failures::explanation(&row.kind);
                    let mut entry = explanation_entry(row.position, title, explanation, investigation);
                    entry.title_message = Some(entry.title.message());
                    entry
                })
                .collect(),
        })
    }

    fn request_work_entry(
        &self,
    ) -> culprit_model::Result<culprit_protocol::reports::current_request_work_report::CurrentRequestWorkEntry> {
        use crate::analysis::current_request_work::build_entry;
        use culprit_model::{Error, locate_error, t};
        use culprit_mssql::request_work::{self as request_work, PlanReading, RequestWorkReader};
        let Self::CurrentRequestWork(row) = self else {
            return Err(locate_error!(Error::invalid(t!("view.current_request_work.invalid"))));
        };
        let work = &row.work;
        let plan = match &work.current_plan {
            MssqlCurrentRequestPlan::Observed { observed_from, observed_until, context, plan } => {
                PlanReading::Observed {
                    from: observed_from,
                    until: observed_until,
                    generation: &context.identity.plan_generation,
                    compiled: &context.identity.created_without_offset,
                    available: plan.is_available(),
                }
            }
            MssqlCurrentRequestPlan::Unavailable { reason } => PlanReading::Unavailable { reason: *reason },
        };
        let details = request_work::details(RequestWorkReader {
            elapsed_ms: work.elapsed_ms,
            cpu_ms: work.cpu_ms,
            reads: &work.reads,
            writes: &work.writes,
            logical_reads: &work.logical_reads,
            rows_returned: &work.rows_returned,
            plan,
        });
        Ok(build_entry(
            row.key()?,
            row.observed_at.clone(),
            row.actor.clone(),
            row.database.clone(),
            row.scope,
            row.statement_identity.clone(),
            row.statement.clone(),
            None,
            details,
        ))
    }

    fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)> {
        match self {
            Self::AgentJobs { snapshot, read_complete } => Some((snapshot.as_ref(), *read_complete)),
            _ => None,
        }
    }

    fn cleanup_observation(&self) -> Option<crate::facts::CleanupObservation<'_>> {
        use crate::facts::CleanupObservation;
        match self {
            Self::MssqlCleanupHorizon(row) => Some(CleanupObservation::Horizon(row)),
            Self::MssqlPersistentVersionStore(store) => Some(CleanupObservation::VersionStore(store)),
            _ => None,
        }
    }

    fn commit_observation(
        &self,
        original: culprit_protocol::reports::commit_pipeline::CommitPipelineOriginal,
    ) -> Option<crate::CommitPipelineFact> {
        use crate::CommitPipelineFact;
        use culprit_mssql::commit_evidence;
        match self {
            Self::FileIo(point) if commit_evidence::is_log_io(point.kind) => {
                Some(CommitPipelineFact::FileIo { original, point: point.clone() })
            }
            Self::ConfiguredLogRateLimits(point) => {
                Some(CommitPipelineFact::ConfiguredRates { original, point: point.clone() })
            }
            Self::MssqlCleanupHorizon(point) => point
                .oldest_confirmed
                .as_deref()
                .filter(|transaction| commit_evidence::has_log_records(transaction.log_record_count.as_deref()))
                .map(|transaction| CommitPipelineFact::Engine {
                    original,
                    fact: Self::MssqlCleanupTransaction(Box::new(transaction.clone())).into(),
                }),
            Self::MssqlDatabaseFile(point) if commit_evidence::is_log_catalog_file(&point.native_type) => {
                Some(CommitPipelineFact::Engine { original, fact: self.clone().into() })
            }
            Self::HyperscaleLogComponent(_) => Some(CommitPipelineFact::Engine { original, fact: self.clone().into() }),
            _ => None,
        }
    }

    fn commit_context_summary(&self) -> Option<ReportText> {
        use culprit_mssql::commit_evidence::LogContext;
        let context = match self {
            Self::MssqlCleanupTransaction(_) => LogContext::Transaction,
            Self::MssqlDatabaseFile(_) => LogContext::Allocation,
            Self::HyperscaleLogComponent(_) => LogContext::RateComponent,
            _ => return None,
        };
        Some(context.summary())
    }

    fn log_file_reset(&self) -> Option<&culprit_model::time::ResetMarker> {
        match self {
            Self::FileIo(file) if culprit_mssql::commit_evidence::is_log_io(file.kind) => Some(&file.reset),
            _ => None,
        }
    }

    fn secondary_recovery_context(
        &self,
        answer: &ReadableSecondaryRecoveryAnswer,
        report: &mut ReadableSecondaryRecoveryReport,
    ) -> culprit_model::Result<BlockingRequestState> {
        use culprit_model::locate_error;
        let Self::ReadableSecondaryRecovery(point) = self else {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        };

        if !point.verified_window().is_some_and(|window| answer.matches_window(&window)) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        report.readers = point.native_blocking_readers();
        if let Some((summary, investigation)) =
            culprit_mssql::secondary_recovery::episode_guidance(point.before.is_some(), point.after.is_some())
        {
            report.summary = summary;
            report.investigation = investigation;
        }

        Ok(point.request_end)
    }
}
