//! Binds every read of SQL Server's table. The read itself says which dataset, fact and names its records get.
use super::{
    EngineFact, MssqlFact,
    capture_binding::{CaptureBinding, require_snapshot},
    selected_snapshot::{bounded_observation, selected_observation, selected_target},
};
use culprit_core::{
    Observation, ObservationBody,
    read_adapter::{FrozenObservation, PageBinding, SnapshotRecord},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_mssql::reads::{
    Answer, Listed, PageOpening, PagedRead, Point, PointRead, ReadRow, RowsFrame, Selected, SelectedFrame,
    SelectedRead, dataset_about,
};
use culprit_protocol::{CollectionStop, TelemetryStream};
use std::marker::PhantomData;

fn admit<R: Listed>(request: &CollectionRequest) -> Result<()> {
    if !R::NAME.recipe().subjects.iter().any(|subject| subject.accepts(&request.subject)) {
        return Err(culprit_mssql::row::invalid_data());
    }
    require_snapshot(request, dataset::<R>())
}

fn dataset<R: Listed>() -> SnapshotDataset {
    R::DATASET.map_native(NativeDataset::Mssql)
}

fn record<R: Listed>(row: R::Row) -> Result<TelemetryRecord> {
    let source = R::SAVED.source;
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
        let RowsFrame { target, partition, window, database_writable, coverage, rows } = frame;
        let records = rows.into_iter().map(record::<R>).collect::<Result<Vec<_>>>()?;
        let window = [window.observed_from.into_string(), window.observed_until.into_string()];
        let snapshot = StateSnapshotDescription::of_rows(dataset::<R>(), window, records.len(), vec![coverage])?;
        let observation = SourceObservation::snapshot_with_role(snapshot, database_writable);
        let description = CollectionDescription::of_read(target, partition, R::SAVED.capture, observation);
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
            sources: vec![R::SAVED.source.into()],
        };
        let observation = SourceObservation::paged(snapshot);
        Ok(CollectionDescription::of_read(target.clone(), partition.clone(), R::SAVED.capture, observation))
    }

    fn record(&self, row: R::Row, _: &R::Header, _: &CollectionDescription) -> Result<SnapshotRecord> {
        let complete_scope = R::is_whole(&row);
        Ok(SnapshotRecord { source: R::SAVED.source.into(), record: record::<R>(row)?, complete_scope })
    }
}

fn target<R: SelectedRead>(request: &CollectionRequest) -> Result<&R::Target> {
    R::target_of(selected_target(request, dataset_about(R::KIND))?).ok_or_else(culprit_mssql::row::invalid_data)
}

impl<R: SelectedRead> CaptureBinding for Selected<R> {
    type Frame = SelectedFrame<R>;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        target::<R>(request).cloned().map(Self)
    }

    fn bind(frame: SelectedFrame<R>, request: &CollectionRequest) -> Result<FrozenObservation> {
        let SelectedFrame { context, target: asked, answer: Answer { seen, coverage, rows } } = frame;
        if target::<R>(request)? != &asked {
            return Err(CollectionStop::SourceChanged.error());
        }
        let writable = context.database_writable.ok_or_else(culprit_mssql::row::invalid_data)?;
        let scope = R::into_scope(Box::new(asked), seen, writable);
        let rows = rows.into_iter().map(|row| MssqlFact::from(R::into_fact(row)));
        bounded_observation(selected_observation(context, coverage, scope, rows)?, &request.budget)
    }
}
