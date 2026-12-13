use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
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
    if full_text_target(request)? != &target {
        return Err(CollectionStop::SourceChanged.error());
    }
    let scope = super::MssqlFact::FullTextPopulationsScope {
        target: Box::new(target),
        metadata: Box::new(metadata),
        database_writable: context.database_writable.ok_or_else(invalid_data)?,
    };
    let observation = super::selected_snapshot::selected_observation(
        context,
        coverage,
        scope,
        rows.into_iter().map(|point| super::MssqlFact::MssqlFullTextPopulation(Box::new(point))),
    )?;
    super::selected_snapshot::bounded_observation(observation, &request.budget)
}

pub fn bind_full_text_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = FullTextPopulationFrame, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<FullTextPopulationFrame, SourceReadMetrics>>> {
    full_text_target(request)?;
    FrozenSource::new(BoundFrozenReader::new(reader, bind_frame), request)
}
