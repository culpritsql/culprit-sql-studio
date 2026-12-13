//! Shared job validation helpers and engine-specific scheduler observations.
use super::{CollectionDescription, Error, SnapshotDataset, SourceObservation};
use crate::{
    Observation,
    facts::{EngineFact, MssqlFact, MysqlFact, PostgresFact},
};
use culprit_model::Result;
use culprit_model::error_detail::CollectionStop;

mod mssql;
mod mysql;
mod postgres;

pub use mssql::{MAX_MSSQL_AGENT_JOB_OBSERVATIONS, MssqlAgentJobsSnapshot};
pub(crate) use mssql::{agent_accepts_row, agent_metadata_matches_snapshot, agent_metadata_matches_source};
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
        let context = source.snapshot_read_context()?;
        let sources = snapshot.sources.clone();
        let fact = match scope {
            Self::Mssql(MssqlFact::MssqlAgentJobsScope { metadata }) => Self::Mssql(MssqlFact::AgentJobs {
                snapshot: Box::new(MssqlAgentJobsSnapshot {
                    context,
                    metadata: metadata.as_ref().clone(),
                    sources,
                    observations,
                }),
                read_complete,
            }),
            Self::Postgres(PostgresFact::TimescaleJobsScope { metadata }) => {
                Self::Postgres(PostgresFact::TimescaleJobs {
                    snapshot: Box::new(TimescaleJobsSnapshot {
                        context,
                        metadata: metadata.as_ref().clone(),
                        sources,
                        observations,
                    }),
                    read_complete,
                })
            }
            Self::Mysql(MysqlFact::MysqlEventsScope { metadata }) => Self::Mysql(MysqlFact::ScheduledEvents {
                snapshot: Box::new(MysqlEventsSnapshot {
                    context,
                    metadata: metadata.as_ref().clone(),
                    sources,
                    observations,
                }),
                read_complete,
            }),
            _ => return Err(culprit_model::locate_error!(invalid())),
        };
        fact.is_valid_jobs_read().then_some(fact).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }
}
