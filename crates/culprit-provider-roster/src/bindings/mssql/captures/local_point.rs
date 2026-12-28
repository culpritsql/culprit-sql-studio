//! Bind boxed database points without losing the source's native identity or its unavailable read.

use super::capture_binding::{CaptureBinding, requested};
use culprit_core::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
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

fn bind_performance_counters(
    read: culprit_mssql::resources::performance::PerformanceRead,
) -> Result<Vec<culprit_core::Observation>> {
    read.into_counter_sets()
        .map(|sample| {
            culprit_core::Observation::from_counters(
                culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id,
                sample,
            )
        })
        .collect()
}

fn bind_frame(frame: LocalPointFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
    let context = frame.context;
    let native_database = Box::new(frame.native_database);
    let database_writable = context.database_writable.ok_or_else(culprit_mssql::row::invalid_data)?;
    let records = match frame.sample {
        Some(LocalPointSample::DatabasePerformanceCounters(read)) => bind_performance_counters(read)?,
        Some(LocalPointSample::SuspectPages(sample)) => {
            let (source, key) = (sample.source.as_str().to_owned(), sample.key.clone());
            let fact = super::MssqlFact::MssqlSuspectPages(Box::new(sample));
            vec![culprit_core::Observation::engine_sample(source, key, fact.into())]
        }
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
    let snapshot = StateSnapshotDescription::of_rows(
        dataset,
        [context.observed_from, context.observed_until],
        records.len(),
        vec![frame.coverage],
    )?;
    Ok(FrozenObservation {
        records,
        description: CollectionDescription::of_read(
            context.target,
            context.partition,
            source,
            SourceObservation::engine_snapshot(snapshot, scope),
        ),
    })
}
