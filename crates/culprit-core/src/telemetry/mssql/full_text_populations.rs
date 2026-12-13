use super::{CollectionDescription, NativeReadContext, Result};
use crate::telemetry::CapturedOperationalRead;
use crate::telemetry::SourceObservation;
use crate::{
    Observation, ObservationBody,
    facts::{EngineFact, MssqlFact},
};
use culprit_model::SourceContinuity;
use culprit_mssql::operations::full_text_populations::{FullTextPopulationRead, FullTextPopulationReport};
use culprit_mssql::operations::full_text_populations::{MSSQL_FULL_TEXT_POPULATIONS_SOURCE, MssqlFullTextPopulation};
use culprit_protocol::CollectionStop;
pub fn full_text_population_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    original(source).map(FullTextPopulationRead::into_context)
}

fn original(source: &CollectionDescription) -> Result<FullTextPopulationRead<'_>> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(EngineFact::Mssql(MssqlFact::FullTextPopulationsScope { target, metadata, database_writable })),
    } = &source.observation
    else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    let context = NativeReadContext {
        target: source.target.clone(),
        partition: source.partition.clone(),
        observed_from: snapshot.observed_from.clone(),
        observed_until: snapshot.observed_until.clone(),
        database_writable: Some(*database_writable),
    };
    if source.source != MSSQL_FULL_TEXT_POPULATIONS_SOURCE
        || source.continuity != SourceContinuity::Unverified
        || !source.observation.covers_request()
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    FullTextPopulationRead::from_original(context, target, metadata, &snapshot.sources[0])
}

pub fn full_text_point_fits_source(point: &MssqlFullTextPopulation, source: &CollectionDescription) -> bool {
    original(source).is_ok_and(|read| read.contains(point))
}

pub fn full_text_populations_from_capture(read: &CapturedOperationalRead) -> Result<FullTextPopulationReport> {
    if !read.is_valid() {
        return Err(culprit_model::locate_error!(invalid()));
    }
    full_text_populations_from_original(
        &read.description,
        &read.observations.iter().collect::<Vec<_>>(),
        read.read_complete,
    )
}

pub fn full_text_populations_from_original(
    source: &CollectionDescription,
    observations: &[&Observation],
    read_complete: bool,
) -> Result<FullTextPopulationReport> {
    let read = original(source)?;
    let points = observations
        .iter()
        .map(|row| match &row.body {
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlFullTextPopulation(point))) if row.is_valid() => {
                Ok((row.key.as_str(), point.as_ref()))
            }
            _ => Err(culprit_model::locate_error!(invalid())),
        })
        .collect::<Result<Vec<_>>>()?;
    read.explain(points, read_complete)
}
fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}
#[cfg(test)]
mod report_tests;
#[cfg(test)]
mod tests;
