//! Project settled SQL Agent rows without changing their original family, key or platform metadata.
use super::MssqlFact;
use crate::{Observation, telemetry::MssqlAgentJobsSnapshot};
use culprit_mssql::agent_jobs::{AgentRow, capture::AgentInventory};
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;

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

pub fn require_agent_selection(request: &crate::telemetry::CollectionRequest) -> culprit_model::error::Result<()> {
    use crate::telemetry::{CollectionSelection, SnapshotDataset};
    request.validate()?;
    if request.selection != CollectionSelection::plain_snapshot(SnapshotDataset::Jobs) {
        return Err(culprit_mssql::row::invalid_data());
    }
    Ok(())
}

pub fn bind_agent_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = AgentInventory, Work = SourceReadMetrics>>,
    request: &crate::telemetry::CollectionRequest,
) -> culprit_model::error::Result<
    crate::read_adapter::FrozenSource<crate::read_adapter::BoundFrozenReader<AgentInventory, SourceReadMetrics>>,
> {
    use crate::read_adapter::{BoundFrozenReader, FrozenSource};
    require_agent_selection(request)?;
    FrozenSource::new(BoundFrozenReader::new(reader, bind_agent_read), request)
}

fn bind_agent_read(
    read: AgentInventory,
    request: &crate::telemetry::CollectionRequest,
) -> culprit_model::error::Result<crate::read_adapter::FrozenObservation> {
    use crate::telemetry::*;
    use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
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
    Ok(crate::read_adapter::FrozenObservation {
        description,
        records: read.observations.into_iter().map(TelemetryRecord::Operational).collect(),
    })
}
