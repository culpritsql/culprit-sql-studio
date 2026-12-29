//! Binds every read of SQL Server's table. The read itself says which dataset, fact and names its records get.
use super::{
    EngineFact, MssqlFact,
    capture_binding::{CaptureBinding, require_snapshot},
};
use culprit_core::{
    Observation, ObservationBody,
    read_adapter::{FrozenObservation, PageBinding, SnapshotRecord},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_mssql::reads::{Listed, PageOpening, PagedRead, Point, PointRead, ReadRow, RowsFrame};
use culprit_protocol::TelemetryStream;
use std::marker::PhantomData;

/// The proof of the owner is a database, so nobody can ask such a read about the whole server.
fn admit<R: Listed>(request: &CollectionRequest) -> Result<()> {
    request.subject.require_database()?;
    require_snapshot(request, dataset::<R>())
}

const fn dataset<R: Listed>() -> SnapshotDataset {
    SnapshotDataset::Native(NativeDataset::Mssql(R::DATASET))
}

fn record<R: Listed>(row: R::Row) -> Result<TelemetryRecord> {
    let source = R::RECIPE.source;
    let key = row.key()?;
    let fact = EngineFact::Mssql(MssqlFact::from(R::into_fact(row)));
    Ok(match dataset::<R>().stream() {
        TelemetryStream::OperationalSamples => {
            TelemetryRecord::Operational(Observation::sample(source, key, ObservationBody::Engine(fact)))
        }
        TelemetryStream::ObjectDefinitions => {
            let definition = ObjectDefinitionRecord::new(source.into(), ObjectDefinitionFact::Engine(fact))?;
            TelemetryRecord::ObjectDefinition(definition)
        }
        _ => return Err(culprit_mssql::row::invalid_data()),
    })
}

impl<R: PointRead> CaptureBinding for Point<R> {
    type Frame = RowsFrame<R::Row>;
    const ENVELOPE_BYTES: Option<usize> = Some(super::STATE_RECORD_ENVELOPE_BYTES);

    fn admit(request: &CollectionRequest) -> Result<Self> {
        admit::<R>(request)?;
        Ok(Self::default())
    }

    fn bind(frame: RowsFrame<R::Row>, _: &CollectionRequest) -> Result<FrozenObservation> {
        let RowsFrame { target, partition, window, local, coverage, rows } = frame;
        let records = rows.into_iter().map(record::<R>).collect::<Result<Vec<_>>>()?;
        let window = [window.observed_from.into_string(), window.observed_until.into_string()];
        let snapshot = StateSnapshotDescription::of_rows(dataset::<R>(), window, records.len(), vec![coverage])?;
        let writable = (local && R::FACTS.local.is_some()).then_some(true);
        let observation = SourceObservation::snapshot_with_role(snapshot, writable);
        let description = CollectionDescription::of_read(target, partition, R::RECIPE.capture, observation);
        Ok(FrozenObservation { records, description })
    }
}

pub(crate) struct PagedBinding<R>(PhantomData<fn() -> R>);

impl<R: PagedRead> PagedBinding<R> {
    pub(crate) fn admit(request: &CollectionRequest) -> Result<Self> {
        request.validate()?;
        admit::<R>(request)?;
        Ok(Self(PhantomData))
    }
}

impl<R: PagedRead> PageBinding<BuiltinCaptureFiles, R::Header, R::Row> for PagedBinding<R> {
    fn description(&self, header: &R::Header) -> Result<CollectionDescription> {
        let (target, partition) = header.owner();
        let snapshot = PagedSnapshotDescription {
            dataset: dataset::<R>(),
            observed_from: header.observed_from().to_owned(),
            sources: vec![R::RECIPE.source.into()],
        };
        let observation = SourceObservation::paged(snapshot);
        Ok(CollectionDescription::of_read(target.clone(), partition.clone(), R::RECIPE.capture, observation))
    }

    fn record(&self, row: R::Row, _: &R::Header, _: &CollectionDescription) -> Result<SnapshotRecord> {
        let complete_scope = R::is_whole(&row);
        Ok(SnapshotRecord { source: R::RECIPE.source.into(), record: record::<R>(row)?, complete_scope })
    }
}
