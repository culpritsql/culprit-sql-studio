use super::{CollectionDescription, NativeReadContext, Result, SnapshotDataset};
use crate::facts::{EngineFact, MssqlFact};
use crate::telemetry::CapturedOperationalRead;
use crate::telemetry::NativeDataset;
use crate::telemetry::{SourceObservation, StateSnapshotDescription};
use crate::{Observation, ObservationBody};
use culprit_model::SourceContinuity;
use culprit_mssql::operations::table_memory::{MSSQL_TABLE_MEMORY_SOURCE, MssqlTableMemory};
use culprit_mssql::operations::table_memory::{TableMemoryRead, TableMemoryReport};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::CollectionStop;
pub fn table_memory_header_is_valid(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TableMemory))
        && snapshot.records <= 1
        && matches!(snapshot.sources.as_slice(), [source] if source.source == MSSQL_TABLE_MEMORY_SOURCE
            && source.records == snapshot.records)
}

/// Original selected object, native source/clock and role only; no recursive CollectionDescription validation.
pub fn table_memory_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    original(source).map(TableMemoryRead::into_context)
}

fn original(source: &CollectionDescription) -> Result<TableMemoryRead<'_>> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(EngineFact::Mssql(MssqlFact::TableMemoryScope { target, metadata, database_writable })),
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
    if source.source != MSSQL_TABLE_MEMORY_SOURCE
        || source.continuity != SourceContinuity::Unverified
        || !table_memory_header_is_valid(snapshot)
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    TableMemoryRead::from_original(context, target, metadata, &snapshot.sources[0], snapshot.records)
}

pub fn table_memory_point_fits_source(point: &MssqlTableMemory, source: &CollectionDescription) -> bool {
    original(source).is_ok_and(|read| read.contains(point))
}

/// Interpret an authenticated original capture. The owner checks the selected table generation and native clocks.
pub fn table_memory_from_capture(read: &CapturedOperationalRead) -> Result<TableMemoryReport> {
    if !read.is_valid() {
        return Err(culprit_model::locate_error!(invalid()));
    }
    table_memory_from_original(&read.description, &read.observations.iter().collect::<Vec<_>>(), read.read_complete)
}

pub fn table_memory_from_original(
    source: &CollectionDescription,
    observations: &[&Observation],
    read_complete: bool,
) -> Result<TableMemoryReport> {
    let read = original(source)?;
    let point = match observations {
        [] => None,
        [row] if row.is_valid() => match &row.body {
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
