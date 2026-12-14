//! Attach the owner's interpretation to the concrete native read.
use super::MssqlFact;
use culprit_model::i18n::ReportText;

pub(crate) trait MssqlReportFact {
    fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)>;
    fn cleanup_observation(&self) -> Option<crate::facts::CleanupObservation<'_>>;
    fn commit_observation(
        &self,
        original: culprit_protocol::reports::commit_pipeline::CommitPipelineOriginal,
    ) -> Option<crate::CommitPipelineFact>;
    fn commit_context_summary(&self) -> Option<ReportText>;
    fn log_file_reset(&self) -> Option<&culprit_model::time::ResetMarker>;
}

impl MssqlReportFact for MssqlFact {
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
}
