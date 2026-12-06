use super::{CollectionDescription, NativeReadContext, Result, SnapshotDataset};
use crate::telemetry::MssqlDataset;
use crate::telemetry::{SourceObservation, StateSnapshotDescription};
use culprit_model::SourceContinuity;
pub use culprit_mssql::operations::table_memory::{
    MSSQL_TABLE_MEMORY_SOURCE, MssqlTableMemory, MssqlTableMemoryMetadata,
};
use culprit_protocol::CollectionStop;
pub fn table_memory_header_is_valid(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::TableMemory)
        && snapshot.records <= 1
        && matches!(snapshot.sources.as_slice(), [source] if source.source == MSSQL_TABLE_MEMORY_SOURCE
            && source.records == snapshot.records)
}

/// Original selected object, native source/clock and role only; no recursive CollectionDescription validation.
pub fn table_memory_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemoryScope {
                target,
                metadata,
                database_writable,
            })),
    } = &source.observation
    else {
        return Err(crate::locate_error!(invalid()));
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
        || !MssqlTableMemory::qualifies_capture(&context, target, metadata, &snapshot.sources[0], snapshot.records)
    {
        return Err(crate::locate_error!(invalid()));
    }
    Ok(context)
}

pub fn table_memory_point_fits_source(point: &MssqlTableMemory, source: &CollectionDescription) -> bool {
    let Ok(context) = table_memory_context(source) else { return false };
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemoryScope { target, metadata, .. })),
        ..
    } = &source.observation
    else {
        return false;
    };
    point.fits_original(&context, target, metadata)
}
fn invalid() -> crate::Error {
    CollectionStop::InvalidPage.error()
}
#[cfg(test)]
mod tests;
