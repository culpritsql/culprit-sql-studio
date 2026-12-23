//! Bind boxed database points without losing the source's native identity or its unavailable read.

use super::capture_binding::{CaptureBinding, requested};
use crate::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

use crate::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::time::SourceContinuity;
use culprit_mssql::local_point::{LocalPoint, LocalPointFrame, LocalPointSample};

impl CaptureBinding for LocalPoint {
    type Frame = LocalPointFrame;
    const ENVELOPE_BYTES: Option<usize> = Some(super::STATE_RECORD_ENVELOPE_BYTES);

    fn admit(request: &CollectionRequest) -> Result<Self> {
        request.subject.require_database()?;
        requested(request, [Self::DatabasePerformanceCounters, Self::SuspectPages], Self::dataset)
    }

    fn bind(frame: LocalPointFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
        bind_frame(frame, request)
    }
}

fn bind_frame(frame: LocalPointFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
    let context = frame.context;
    let native_database = Box::new(frame.native_database);
    let database_writable = context.database_writable.ok_or_else(culprit_mssql::row::invalid_data)?;
    let records = match frame.sample {
        Some(LocalPointSample::DatabasePerformanceCounters(read)) => super::bind_performance_counters(read)?,
        Some(LocalPointSample::SuspectPages(row)) => vec![suspect_page_observation(row)],
        None => vec![],
    }
    .into_iter()
    .map(TelemetryRecord::Operational)
    .collect::<Vec<_>>();
    let TelemetryCollection::Snapshot(dataset) = request.collection() else {
        return Err(culprit_mssql::row::invalid_data());
    };
    let (source, scope) = match dataset {
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::DatabasePerformanceCounters)) => (
            LocalPoint::DatabasePerformanceCounters.capture_source(),
            super::MssqlFact::DatabasePerformanceCountersScope { native_database, database_writable },
        ),
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::SuspectPages)) => (
            LocalPoint::SuspectPages.capture_source(),
            super::MssqlFact::SuspectPagesScope { native_database, database_writable },
        ),
        _ => return Err(culprit_mssql::row::invalid_data()),
    };
    let snapshot = StateSnapshotDescription {
        dataset,
        observed_from: context.observed_from,
        observed_until: context.observed_until,
        records: records.len().try_into().map_err(|_| culprit_mssql::row::invalid_data())?,
        sources: vec![frame.coverage],
    };
    Ok(FrozenObservation {
        records,
        description: CollectionDescription {
            target: context.target,
            partition: context.partition,
            source: source.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::engine_snapshot(snapshot, scope),
        },
    })
}
