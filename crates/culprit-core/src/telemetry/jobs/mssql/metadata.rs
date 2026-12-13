//! Bind SQL Server Agent's declaration to the original host snapshot or retained row.
use crate::telemetry::{CollectionDescription, SnapshotDataset, StateSnapshotDescription};
use culprit_model::ObservationBounds;
use culprit_mssql::agent_jobs::AgentRowRef;
use culprit_mssql::agent_jobs::JOBS as MSSQL_AGENT_JOBS_SOURCE;
use culprit_mssql::agent_jobs::MssqlAgentJobsMetadata;

pub(crate) fn agent_metadata_matches_snapshot(
    metadata: &MssqlAgentJobsMetadata,
    snapshot: &StateSnapshotDescription,
) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Jobs
        && metadata.matches_sources(snapshot.records, &snapshot.sources)
}

pub(crate) fn agent_metadata_matches_source(
    metadata: &MssqlAgentJobsMetadata,
    source: &CollectionDescription,
    snapshot: &StateSnapshotDescription,
) -> bool {
    agent_metadata_matches_snapshot(metadata, snapshot)
        && source.source == MSSQL_AGENT_JOBS_SOURCE
        && metadata.matches_partition(&source.target, &source.partition)
}

pub(crate) fn agent_accepts_row(
    metadata: &MssqlAgentJobsMetadata,
    snapshot: &StateSnapshotDescription,
    row: &crate::Observation,
) -> bool {
    row.is_valid()
        && ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until).is_some_and(|bounds| {
            row.body.mssql_agent_row().is_some_and(|point| point.fits(metadata, &row.source, &bounds))
        })
}

impl crate::ObservationBody {
    pub(crate) fn mssql_agent_row(&self) -> Option<AgentRowRef<'_>> {
        use crate::facts::{EngineFact, MssqlFact};
        let Self::Engine(EngineFact::Mssql(fact)) = self else { return None };
        match fact {
            MssqlFact::MssqlAgentJob(point) => Some(AgentRowRef::Job(point)),
            MssqlFact::MssqlAgentStep(point) => Some(AgentRowRef::Step(point)),
            MssqlFact::MssqlAgentHistory(point) => Some(AgentRowRef::History(point)),
            MssqlFact::MssqlAgentContext(point) => Some(AgentRowRef::Context(point)),
            _ => None,
        }
    }
}
