//! SQL Server native request-memory rows tied to the host capture and its authenticated context.
use super::{CollectionDescription, NativeReadContext, Result, SnapshotDataset};
use crate::telemetry::MssqlDataset;
use crate::telemetry::{ActivityObservation, SourceReadExecutionScope};
pub use culprit_mssql::request_work::memory::{
    ExecutionGrantQueue, ExecutionGrantResourceObservation, ExecutionGrantState, GrantStatementRelationship,
    MAX_REQUEST_MEMORY_OBSERVATIONS, MssqlStoredTempdbDataLimits, MssqlWorkloadGroupTempdbObservation,
    RequestGrantAssociation,
};
use culprit_protocol::CollectionStop;
pub type ExecutionGrantObservation =
    culprit_mssql::request_work::memory::ExecutionGrantObservation<ActivityObservation>;
pub type RequestMemorySnapshot = culprit_mssql::request_work::memory::RequestMemorySnapshot<ActivityObservation>;

/// Use the original acquisition context. A logical history snapshot retains its own source policy.
pub fn request_memory_acquisition_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    if source
        .observation
        .snapshot()
        .is_none_or(|header| header.dataset != SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory))
    {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    if source.observation.source_read_header().is_some() {
        SourceReadExecutionScope::context_from_source(source)
    } else {
        source.snapshot_read_context()
    }
}

pub(crate) fn request_grant_fits_source(grant: &ExecutionGrantObservation, source: &CollectionDescription) -> bool {
    grant.workload_group_tempdb.is_none()
        || request_memory_acquisition_context(source).is_ok_and(|context| grant.fits_context(&context))
}

#[cfg(test)]
pub(in crate::telemetry) mod tests;
#[cfg(test)]
mod workload_group_tempdb;
