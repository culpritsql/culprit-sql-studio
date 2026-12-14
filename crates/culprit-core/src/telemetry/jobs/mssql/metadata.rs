//! Bind SQL Server Agent's declaration to the original host snapshot or retained row.
use crate::telemetry::{CollectionDescription, SourceObservation, StateSnapshotDescription};
use culprit_model::ObservationBounds;
use culprit_mssql::agent_jobs::AgentRowRef;
use culprit_mssql::agent_jobs::MssqlAgentJobsMetadata;
use culprit_mssql::agent_jobs::incidents::AgentOriginal;

impl CollectionDescription {
    pub(crate) fn agent_original(&self) -> Option<AgentOriginal<'_>> {
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentJobsScope { metadata })),
        } = &self.observation
        else {
            return None;
        };
        metadata.original(super::super::scheduler_original(self, snapshot)?)
    }
}

pub(crate) fn agent_metadata_matches_source(
    metadata: &MssqlAgentJobsMetadata,
    source: &CollectionDescription,
    snapshot: &StateSnapshotDescription,
) -> bool {
    super::super::scheduler_original(source, snapshot).and_then(|header| metadata.original(header)).is_some()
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
        use crate::facts::EngineFact;
        let Self::Engine(EngineFact::Mssql(fact)) = self else { return None };
        fact.agent_row()
    }
}
