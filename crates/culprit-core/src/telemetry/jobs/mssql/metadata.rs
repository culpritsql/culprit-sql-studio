//! Bind SQL Server Agent's declaration to the original host snapshot or retained row.
use super::{MssqlAgentAvailability, MssqlAgentJobsMetadata};
use crate::Observation;
use crate::ObservationBody;
use crate::telemetry::MSSQL_AGENT_JOBS_SOURCE;
use crate::telemetry::{CollectionDescription, SnapshotDataset, StateSnapshotDescription};
use culprit_model::ObservationBounds;
use culprit_mssql::agent_jobs::AgentPoint;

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
    use crate::{
        ObservationBody,
        facts::{EngineFact, MssqlFact},
    };

    if !row.is_valid() || metadata.availability != MssqlAgentAvailability::Supported {
        return false;
    }
    let Some(bounds) = ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until) else {
        return false;
    };
    let point: &dyn AgentPoint = match &row.body {
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentJob(point))) => point.as_ref(),
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentStep(point))) => point.as_ref(),
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentHistory(point))) => point.as_ref(),
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentContext(point))) => point.as_ref(),
        _ => return false,
    };
    row.source == point.source() && bounds.contains(point.observed_at().as_str()) && point.supported_by(metadata)
}
