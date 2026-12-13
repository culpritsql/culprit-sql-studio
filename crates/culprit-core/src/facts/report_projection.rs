//! Project report inputs out of the concrete saved evidence union.

use culprit_mssql::operations::transactions::MssqlCleanupHorizon;
use culprit_mysql_knowledge::request_work::MysqlCurrentRequestWorkObservation;
use culprit_postgres_knowledge::retention::{RetentionCoverage, RetentionObservation};

use crate::{Observation, ObservationBody, telemetry::*};
use culprit_model::{Error, Result, locate_error, t};
use culprit_model::{error_detail::CollectionStop, identity::BlockingRequestState};

pub(crate) enum CleanupObservation<'a> {
    Holder(&'a RetentionObservation),
    Coverage(&'a RetentionCoverage),
    Horizon(&'a MssqlCleanupHorizon),
    VersionStore(&'a culprit_mssql::operations::persistent_versions::MssqlPersistentVersionStore),
}

impl CleanupObservation<'_> {
    pub(crate) fn is_empty_horizon(&self) -> bool {
        matches!(self, Self::Horizon(row) if row.is_empty())
    }
}

impl ObservationBody {
    pub(crate) fn cleanup_observation(&self) -> Option<CleanupObservation<'_>> {
        self.engine_fact()?.cleanup_observation()
    }

    pub(crate) fn log_file_reset(&self) -> Option<&culprit_model::time::ResetMarker> {
        self.engine_fact()?.log_file_reset()
    }

    pub(crate) fn statement_event_work(&self) -> Option<&MysqlCurrentRequestWorkObservation> {
        self.engine_fact()?.statement_event_work()
    }
}

impl Observation {
    /// Bind each source-qualified cleanup point before using it in a scan or replayed report.
    pub(crate) fn cleanup_point(&self) -> Option<CleanupObservation<'_>> {
        use culprit_mssql::operations::reads::cleanup::CleanupFamily;
        let point = self.body.cleanup_observation()?;
        let family = match point {
            CleanupObservation::Horizon(_) => CleanupFamily::Horizon,
            CleanupObservation::VersionStore(_) => CleanupFamily::Persistent,
            CleanupObservation::Holder(_) | CleanupObservation::Coverage(_) => return Some(point),
        };
        family.accepts_source(&self.source).then_some(point)
    }

    pub(crate) fn request_work_entry(
        &self,
        context: &culprit_protocol::NativeReadContext,
    ) -> Result<culprit_protocol::reports::current_request_work_report::CurrentRequestWorkEntry> {
        let invalid = || locate_error!(Error::invalid(t!("view.current_request_work.invalid")));
        if !self.is_valid() {
            return Err(invalid());
        }
        self.body.engine_fact().ok_or_else(invalid)?.request_work_entry(context)
    }

    pub(crate) fn maintenance_progress_entry(&self) -> Result<crate::MaintenanceProgressEntry> {
        let invalid = || locate_error!(Error::invalid(t!("view.maintenance_progress.invalid")));
        if !self.is_valid() {
            return Err(invalid());
        }
        self.body.engine_fact().ok_or_else(invalid)?.maintenance_progress_entry()
    }

    pub(crate) fn maintenance_progress_fits(&self, source: &CollectionDescription) -> bool {
        self.is_valid() && self.body.engine_fact().is_some_and(|fact| fact.fits_maintenance_progress_source(source))
    }

    pub(crate) fn secondary_recovery_context(
        &self,
        answer: &ReadableSecondaryRecoveryAnswer,
        report: &mut ReadableSecondaryRecoveryReport,
    ) -> Result<BlockingRequestState> {
        self.body
            .engine_fact()
            .ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?
            .secondary_recovery_context(answer, report)
    }
}

pub(crate) fn maintenance_native_limitations(snapshot: &MaintenanceProgressSnapshot, limitations: &mut Vec<String>) {
    super::EngineFact::collect_maintenance_limitations(
        snapshot.observations.iter().filter_map(|row| row.body.engine_fact()),
        limitations,
    );
}
