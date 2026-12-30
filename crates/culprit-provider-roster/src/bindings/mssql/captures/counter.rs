//! Frame the original SQL Server waits with their selected scope and native coverage.

use super::capture_binding::{CaptureBinding, require_snapshot};
use culprit_core::telemetry::NativeDataset;
use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_mssql::{
    dataset::MssqlDataset,
    resources::{
        pool,
        reads::counters::{CounterFrame, WaitCounterRequest},
    },
};

const DATASET: SnapshotDataset = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters));

impl CaptureBinding for WaitCounterRequest {
    type Frame = CounterFrame;
    const ENVELOPE_BYTES: Option<usize> = Some(super::STATE_RECORD_ENVELOPE_BYTES);

    fn admit(request: &CollectionRequest) -> Result<Self> {
        require_snapshot(request, DATASET)?;
        Ok(Self)
    }

    fn bind(frame: CounterFrame, _: &CollectionRequest) -> Result<FrozenObservation> {
        let source = frame.capture_source().ok_or_else(culprit_mssql::row::invalid_data)?;
        let records: Vec<_> =
            frame.rows.into_iter().map(|sample| TelemetryRecord::WaitCounter(sample.into())).collect();
        let snapshot = StateSnapshotDescription::of_rows(
            DATASET,
            [frame.context.observed_from, frame.context.observed_until],
            records.len(),
            vec![frame.coverage],
        )?;
        let observation = match frame.pool {
            Some(authority) => SourceObservation::engine_snapshot(
                snapshot,
                super::MssqlFact::MssqlPoolCurrentScope { authority: Box::new(authority) },
            ),
            None => SourceObservation::plain_snapshot(snapshot),
        };
        let description =
            CollectionDescription::of_read(frame.context.target, frame.context.partition, source, observation);
        pool::recorded_authority(&description)?;
        Ok(FrozenObservation { records, description })
    }
}
