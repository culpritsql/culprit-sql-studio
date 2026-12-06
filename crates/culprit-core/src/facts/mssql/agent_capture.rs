//! Project settled SQL Agent rows without changing their original family, key or platform metadata.
use super::MssqlFact;
use crate::{Observation, telemetry::MssqlAgentJobsSnapshot};
use culprit_mssql::agent_jobs::{AgentRow, capture::AgentInventory};

pub fn bind_agent_inventory(read: AgentInventory) -> MssqlAgentJobsSnapshot {
    MssqlAgentJobsSnapshot {
        context: read.context,
        metadata: read.metadata,
        sources: read.sources,
        observations: read
            .observations
            .into_iter()
            .map(|sample| {
                let fact = match sample.row {
                    AgentRow::Job(row) => MssqlFact::MssqlAgentJob(Box::new(row)),
                    AgentRow::Step(row) => MssqlFact::MssqlAgentStep(Box::new(row)),
                    AgentRow::History(row) => MssqlFact::MssqlAgentHistory(Box::new(row)),
                    AgentRow::Context(row) => MssqlFact::MssqlAgentContext(Box::new(row)),
                };
                Observation::engine_sample(sample.source.as_str(), sample.key, fact.into())
            })
            .collect(),
    }
}
