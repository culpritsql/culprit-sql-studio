use super::{EngineFact, MssqlFact};
use crate::{Observation, ObservationBody, telemetry::*};
use culprit_mssql::agent_jobs::MssqlAgentJobsMetadata;
use culprit_mssql::agent_jobs::incidents::{FailedAgentRun, failed_summary};

pub(crate) struct AgentOriginal<'a> {
    source: &'a CollectionDescription,
    snapshot: &'a StateSnapshotDescription,
    metadata: &'a MssqlAgentJobsMetadata,
}

impl CollectionDescription {
    pub(crate) fn agent_original(&self) -> Option<AgentOriginal<'_>> {
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope: Some(EngineFact::Mssql(MssqlFact::MssqlAgentJobsScope { metadata })),
        } = &self.observation
        else {
            return None;
        };
        Some(AgentOriginal { source: self, snapshot, metadata })
    }
}

impl AgentOriginal<'_> {
    pub(crate) fn accepts_source(&self) -> bool {
        agent_metadata_matches_source(self.metadata, self.source, self.snapshot)
    }

    pub(crate) fn failed_run<'a>(&self, row: &'a Observation) -> Option<FailedAgentRun<'a>> {
        let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlAgentHistory(run))) = &row.body else {
            return None;
        };
        agent_accepts_row(self.metadata, self.snapshot, row).then_some(())?;
        failed_summary(&row.key, &run.job_id, &run.instance_id, &run.step_id, run.run_status)
    }
}
