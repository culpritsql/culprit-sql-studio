//! Project settled SQL Agent rows without changing their original family, key or platform metadata.
use super::MssqlFact;
use super::capture_binding::{CaptureBinding, require_snapshot};
use crate::{Observation, read_adapter::FrozenObservation, telemetry::*};
use culprit_model::{error::Result, error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::agent_jobs::reads::inventory::AgentJobsRequest;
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

impl CaptureBinding for AgentJobsRequest {
    type Frame = AgentInventory;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        require_snapshot(request, SnapshotDataset::Jobs)?;
        Ok(Self)
    }

    fn bind(read: AgentInventory, request: &CollectionRequest) -> Result<FrozenObservation> {
        bind_agent_read(read, request)
    }
}

fn bind_agent_read(read: AgentInventory, request: &CollectionRequest) -> Result<FrozenObservation> {
    let read = bind_agent_inventory(read);
    let description = CollectionDescription {
        target: read.context.target,
        partition: read.context.partition,
        source: culprit_mssql::agent_jobs::JOBS.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Jobs,
                observed_from: read.context.observed_from,
                observed_until: read.context.observed_until,
                records: read.observations.len() as u32,
                sources: read.sources,
            },
            MssqlFact::MssqlAgentJobsScope { metadata: Box::new(read.metadata) },
        ),
    };
    if let Err(mismatch) = description.matches_request(request) {
        return Err(CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch));
    }
    Ok(FrozenObservation {
        description,
        records: read.observations.into_iter().map(TelemetryRecord::Operational).collect(),
    })
}
