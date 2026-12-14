//! Shared job validation helpers and engine-specific scheduler observations.
use super::{CollectionDescription, Error, SnapshotDataset, SourceObservation};
use crate::{Observation, facts::EngineFact};
use culprit_model::Result;
use culprit_model::error_detail::CollectionStop;

mod mssql;
mod mysql;
mod postgres;

pub use mssql::{MAX_MSSQL_AGENT_JOB_OBSERVATIONS, MssqlAgentJobsSnapshot};
pub(crate) use mssql::{agent_accepts_row, agent_metadata_matches_source};
pub(crate) use mysql::event_metadata_matches_snapshot;
pub use mysql::{
    MAX_MYSQL_SCHEDULED_EVENTS, MysqlEventsSnapshot, bind_event_acquisition, check_mysql_event_wire_size,
    event_fits_source, event_metadata_matches_source,
};
pub use postgres::TimescaleJobsSnapshot;
pub(crate) use postgres::{
    timescale_metadata_accepts, timescale_metadata_matches_snapshot, timescale_metadata_matches_source,
};

pub(in crate::telemetry::jobs) fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

fn scheduler_original<'a>(
    source: &'a CollectionDescription,
    snapshot: &'a super::StateSnapshotDescription,
) -> Option<culprit_protocol::scheduler::SchedulerOriginal<'a>> {
    if snapshot.dataset != SnapshotDataset::Jobs || !snapshot.is_valid() {
        return None;
    }
    Some(culprit_protocol::scheduler::SchedulerOriginal {
        source: &source.source,
        target: &source.target,
        partition: &source.partition,
        observed_from: &snapshot.observed_from,
        observed_until: &snapshot.observed_until,
        records: snapshot.records,
        coverage: &snapshot.sources,
    })
}

impl EngineFact {
    /// Bind one scheduler inventory to its recorded scope. Only the native reader
    /// decides whether the retained rows account for a complete or partial read.
    pub fn jobs_from_source(
        source: &CollectionDescription,
        observations: Vec<Observation>,
        read_complete: bool,
    ) -> Result<Self> {
        let SourceObservation::Snapshot { snapshot, header: None, scope: Some(scope) } = &source.observation else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if snapshot.dataset != SnapshotDataset::Jobs {
            return Err(culprit_model::locate_error!(invalid()));
        }
        // This verifies the source partition against the native scheduler metadata.
        let rows = culprit_protocol::scheduler::SchedulerRows {
            context: source.snapshot_read_context()?,
            sources: snapshot.sources.clone(),
            observations,
        };
        scope.bind_jobs(rows, read_complete).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }
}
