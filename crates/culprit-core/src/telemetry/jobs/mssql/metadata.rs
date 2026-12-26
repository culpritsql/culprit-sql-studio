//! Bind SQL Server Agent's declaration to the original host snapshot or retained row.
use crate::telemetry::{CollectionDescription, SourceObservation};
use culprit_mssql::agent_jobs::AgentRowRef;
use culprit_mssql::agent_jobs::incidents::AgentOriginal;
use culprit_protocol::scheduler::SchedulerOriginal;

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
        metadata.original(SchedulerOriginal::of(self, snapshot)?)
    }
}

impl crate::ObservationBody {
    pub(crate) fn mssql_agent_row(&self) -> Option<AgentRowRef<'_>> {
        use crate::facts::EngineFact;
        let Self::Engine(EngineFact::Mssql(fact)) = self else { return None };
        fact.agent_row()
    }
}
