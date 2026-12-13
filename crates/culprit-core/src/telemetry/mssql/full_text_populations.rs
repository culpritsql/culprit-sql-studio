use super::{CollectionDescription, NativeReadContext, Result};
use crate::telemetry::CapturedOperationalRead;
use crate::{
    Observation, ObservationBody,
    facts::{EngineFact, MssqlFact},
};
use culprit_mssql::facts::selected::SelectedRead;
use culprit_mssql::operations::full_text_populations::MssqlFullTextPopulation;
use culprit_mssql::operations::full_text_populations::{FullTextPopulationRead, FullTextPopulationReport};
use culprit_protocol::CollectionStop;
pub fn full_text_population_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    original(source).map(FullTextPopulationRead::into_context)
}

fn original(source: &CollectionDescription) -> Result<FullTextPopulationRead<'_>> {
    let SelectedRead::FullTextPopulations(read) = source.selected_mssql_read()? else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    Ok(read)
}

pub fn full_text_point_fits_source(point: &MssqlFullTextPopulation, source: &CollectionDescription) -> bool {
    original(source).is_ok_and(|read| read.contains(point))
}

pub fn full_text_populations_from_capture(read: &CapturedOperationalRead) -> Result<FullTextPopulationReport> {
    if !read.is_valid() {
        return Err(culprit_model::locate_error!(invalid()));
    }
    explain_rows(&read.description, read.observations.iter(), read.read_complete)
}

pub fn full_text_populations_from_original(
    source: &CollectionDescription,
    observations: &[&Observation],
    read_complete: bool,
) -> Result<FullTextPopulationReport> {
    explain_rows(source, observations.iter().copied(), read_complete)
}

fn explain_rows<'a>(
    source: &CollectionDescription,
    observations: impl Iterator<Item = &'a Observation>,
    read_complete: bool,
) -> Result<FullTextPopulationReport> {
    let read = original(source)?;
    let points = observations.map(|row| match &row.body {
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlFullTextPopulation(point))) if row.is_valid() => {
            Ok((row.key.as_str(), point.as_ref()))
        }
        _ => Err(culprit_model::locate_error!(invalid())),
    });
    read.explain(points, read_complete)
}
fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}
#[cfg(test)]
mod report_tests;
#[cfg(test)]
mod tests;
