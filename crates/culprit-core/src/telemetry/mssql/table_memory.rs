use super::{CollectionDescription, NativeReadContext, Result};
use crate::facts::{EngineFact, MssqlFact};
use crate::telemetry::CapturedOperationalRead;
use crate::{Observation, ObservationBody};
use culprit_mssql::facts::selected::SelectedRead;
use culprit_mssql::operations::table_memory::MssqlTableMemory;
use culprit_mssql::operations::table_memory::{TableMemoryRead, TableMemoryReport};
use culprit_protocol::CollectionStop;

/// Original selected object, native source/clock and role only; no recursive CollectionDescription validation.
pub fn table_memory_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    original(source).map(TableMemoryRead::into_context)
}

fn original(source: &CollectionDescription) -> Result<TableMemoryRead<'_>> {
    let SelectedRead::TableMemory(read) = source.selected_mssql_read()? else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    Ok(read)
}

pub fn table_memory_point_fits_source(point: &MssqlTableMemory, source: &CollectionDescription) -> bool {
    original(source).is_ok_and(|read| read.contains(point))
}

/// Interpret an authenticated original capture. The owner checks the selected table generation and native clocks.
pub fn table_memory_from_capture(read: &CapturedOperationalRead) -> Result<TableMemoryReport> {
    if !read.is_valid() {
        return Err(culprit_model::locate_error!(invalid()));
    }
    explain_rows(&read.description, read.observations.iter(), read.read_complete)
}

pub fn table_memory_from_original(
    source: &CollectionDescription,
    observations: &[&Observation],
    read_complete: bool,
) -> Result<TableMemoryReport> {
    explain_rows(source, observations.iter().copied(), read_complete)
}

fn explain_rows<'a>(
    source: &CollectionDescription,
    mut observations: impl Iterator<Item = &'a Observation>,
    read_complete: bool,
) -> Result<TableMemoryReport> {
    let read = original(source)?;
    let point = match (observations.next(), observations.next()) {
        (None, None) => None,
        (Some(row), None) if row.is_valid() => match &row.body {
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlTableMemory(point))) => Some(point.as_ref()),
            _ => return Err(culprit_model::locate_error!(invalid())),
        },
        _ => return Err(culprit_model::locate_error!(invalid())),
    };
    read.explain(point, read_complete)
}
fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}
#[cfg(test)]
mod report_tests;
#[cfg(test)]
mod tests;
