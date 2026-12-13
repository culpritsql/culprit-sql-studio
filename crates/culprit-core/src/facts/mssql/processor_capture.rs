//! Bind the independently observed CPU/NUMA populations and the original instance epoch.

use crate::telemetry::NativeDataset;
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::MssqlDataset;

use crate::{
    Observation,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::time::SourceContinuity;
use culprit_mssql::resources::processor_capture::{ProcessorFrame, ProcessorPopulation, ProcessorRead};

pub fn bind_processor_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = ProcessorFrame, Work = SourceReadMetrics>>,
    point: ProcessorRead,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<ProcessorFrame, SourceReadMetrics>>> {
    request.validate()?;
    if request.selection
        != CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(point.dataset())))
    {
        return Err(culprit_mssql::row::invalid_data());
    }
    let request = CollectionRequest { budget: point.budget(&request.budget), ..request.clone() };
    FrozenSource::with_envelope(BoundFrozenReader::new(reader, bind_frame), &request, super::STATE_RECORD_ENVELOPE)
}
fn bind_frame(frame: ProcessorFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
    let point = match request.collection() {
        TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu))) => {
            ProcessorRead::ProcessCpu
        }
        TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::NumaNodes))) => {
            ProcessorRead::NumaNodes
        }
        _ => return Err(culprit_mssql::row::invalid_data()),
    };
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
