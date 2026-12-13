use crate::telemetry::NativeDataset;
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::operations::full_text_populations::MSSQL_FULL_TEXT_POPULATIONS_SOURCE;
use culprit_mssql::operations::full_text_populations::{FullTextPopulationFrame, FullTextPopulationOrigin};
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql::row::invalid_data;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::full_text::MssqlFullTextPopulationTarget;

pub fn full_text_target(request: &CollectionRequest) -> Result<&MssqlFullTextPopulationTarget> {
    let super::MssqlFact::FullTextPopulationsSelection(target) =
        super::selected_snapshot::selected_target(request, MssqlDataset::FullTextPopulations)?
    else {
        return Err(invalid_data());
    };
    Ok(target)
}

fn bind_frame(frame: FullTextPopulationFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
    let FullTextPopulationFrame { origin, coverage, rows } = frame;
    let FullTextPopulationOrigin { context, target, metadata } = origin;
    let metadata = Box::new(metadata);
    if full_text_target(request)? != &target {
        return Err(CollectionStop::SourceChanged.error());
    }
    let records = rows
        .into_iter()
        .map(|point| {
            Ok(TelemetryRecord::Operational(crate::Observation::engine_sample(
                MSSQL_FULL_TEXT_POPULATIONS_SOURCE,
                point.key()?,
                super::EngineFact::Mssql(super::MssqlFact::MssqlFullTextPopulation(Box::new(point))),
            )))
        })
        .collect::<Result<Vec<_>>>()?;
    let description = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: MSSQL_FULL_TEXT_POPULATIONS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::FullTextPopulations)),
                observed_from: context.observed_from,
                observed_until: context.observed_until,
                records: records.len() as u32,
                sources: vec![coverage],
            },
            crate::facts::MssqlFact::FullTextPopulationsScope {
                metadata,
                target: Box::new(target),
                database_writable: context.database_writable.ok_or_else(invalid_data)?,
            },
        ),
    };
    super::selected_snapshot::bounded_observation(description, records, &request.budget)
}

pub fn bind_full_text_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = FullTextPopulationFrame, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<FullTextPopulationFrame, SourceReadMetrics>>> {
    full_text_target(request)?;
    FrozenSource::new(BoundFrozenReader::new(reader, bind_frame), request)
}
