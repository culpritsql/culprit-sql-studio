//! Project report inputs out of the concrete saved evidence union.

use culprit_mssql::operations::transactions::MssqlCleanupHorizon;
use culprit_mysql_knowledge::request_work::MysqlCurrentRequestWorkObservation;
use culprit_postgres_knowledge::retention::{RetentionCoverage, RetentionObservation};

use crate::{Observation, ObservationBody, facts::EngineFact};
use culprit_checks::views::current_request_work::entry;
use culprit_model::{Error, Result, locate_error, t};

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
        // Reuse the key that is_valid just verified against this native point.
        match self.body.engine_fact().ok_or_else(invalid)? {
            EngineFact::Mssql(fact) => entry(context, fact.current_request_work().ok_or_else(invalid)?, &self.key),
            EngineFact::Postgres(fact) => entry(context, fact.current_request_work().ok_or_else(invalid)?, &self.key),
            EngineFact::Mysql(fact) => entry(context, fact.statement_event_work().ok_or_else(invalid)?, &self.key),
            EngineFact::Clickhouse(fact) => entry(context, fact.current_request_work().ok_or_else(invalid)?, &self.key),
            EngineFact::Yugabyte(_) | EngineFact::Sqlite(_) => Err(invalid()),
        }
    }

    pub(crate) fn maintenance_progress_entry(
        &self,
        limitations: &mut Vec<String>,
    ) -> Result<crate::MaintenanceProgressEntry> {
        let invalid = || locate_error!(Error::invalid(t!("view.maintenance_progress.invalid")));
        if !self.is_valid() {
            return Err(invalid());
        }
        self.body.engine_fact().ok_or_else(invalid)?.maintenance_progress_entry(limitations)
    }
}
