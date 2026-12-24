//! Bind the independently observed CPU/NUMA populations and the original instance epoch.

use super::capture_binding::{CaptureBinding, requested};
use crate::telemetry::NativeDataset;

use crate::{Observation, read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::time::SourceContinuity;
use culprit_mssql::resources::processor_capture::{ProcessorFrame, ProcessorPopulation, ProcessorRead};

impl CaptureBinding for ProcessorRead {
    type Frame = ProcessorFrame;
    const ENVELOPE_BYTES: Option<usize> = Some(super::STATE_RECORD_ENVELOPE_BYTES);

    fn admit(request: &CollectionRequest) -> Result<Self> {
        requested(request, [Self::ProcessCpu, Self::NumaNodes], Self::dataset)
    }

    fn bind(frame: ProcessorFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
        bind_frame(frame, request)
    }
}
fn bind_frame(frame: ProcessorFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
    let point = ProcessorRead::admit(request)?;
    let mut records = Vec::new();
    for population in frame.populations {
        match population {
            ProcessorPopulation::Topology(topology) => {
                records.extend(super::bind_processor_topology(&topology)?.into_iter().map(TelemetryRecord::Operational))
            }
            ProcessorPopulation::Counters { source, rows } => {
                for row in rows {
                    records.push(TelemetryRecord::Operational(Observation::from_counters(source, row)?));
                }
            }
        }
    }
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(point.dataset())),
        observed_from: frame.context.observed_from,
        observed_until: frame.context.observed_until,
        records: records.len().try_into().map_err(|_| culprit_mssql::row::invalid_data())?,
        sources: frame.sources,
    };
    Ok(FrozenObservation {
        records,
        description: CollectionDescription {
            target: frame.context.target,
            partition: frame.context.partition,
            source: point.source().into(),
            observation: SourceObservation::plain_snapshot(snapshot),
            continuity: SourceContinuity::Unverified,
        },
    })
}
