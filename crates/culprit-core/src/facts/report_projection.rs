//! Project report inputs out of the concrete saved evidence union.
use crate::{Observation, ObservationBody, telemetry::*};
use culprit_model::{Error, Result, locate_error, t};

pub(crate) enum CleanupObservation<'a> {
    Holder(&'a RetentionObservation),
    Coverage(&'a RetentionCoverage),
    Horizon(&'a MssqlCleanupHorizon),
    VersionStore,
}

impl CleanupObservation<'_> {
    pub(crate) fn is_empty_horizon(&self) -> bool {
        matches!(self, Self::Horizon(row)
            if row.oldest_confirmed.is_none() && row.oldest_unattributed_versioning.is_none())
    }
}

impl ObservationBody {
    pub(crate) fn cleanup_observation(&self) -> Option<CleanupObservation<'_>> {
        self.engine_fact()?.cleanup_observation()
    }

    pub(crate) fn log_file_reset(&self) -> Option<&crate::ResetMarker> {
        self.engine_fact()?.log_file_reset()
    }

    pub(crate) fn statement_event_work(&self) -> Option<&MysqlCurrentRequestWorkObservation> {
        self.engine_fact()?.statement_event_work()
    }
}

impl Observation {
    pub(crate) fn request_work_entry(&self) -> Result<crate::CurrentRequestWorkEntry> {
        let invalid = || locate_error!(Error::invalid(t!("view.current_request_work.invalid")));
        if !self.is_valid() {
            return Err(invalid());
        }
        self.body.engine_fact().ok_or_else(invalid)?.request_work_entry()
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

impl MaintenanceProgressSnapshot {
    pub(crate) fn native_limitations(&self, limitations: &mut Vec<String>) {
        if self
            .observations
            .iter()
            .any(|row| row.body.engine_fact().is_some_and(super::EngineFact::has_member_progress))
        {
            limitations.push(culprit_yugabyte_knowledge::maintenance_progress::limitation());
        }
        culprit_postgres_knowledge::maintenance_progress::limitations(
            self.observations.iter().filter_map(|row| row.body.engine_fact()?.maintenance_work()),
            limitations,
        );
    }
}
