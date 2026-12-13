//! Selected current catalog rows. Rowgroup numbers and HoBTs establish neither continuity nor reclaimable bytes.

use super::{CollectionDescription, NativeReadContext, Result, SnapshotDataset};
use crate::telemetry::NativeDataset;
use crate::telemetry::{SourceObservation, StateSnapshotDescription};
use culprit_model::error::Error;
use culprit_model::{SourceContinuity, StateSourceCoverage};
use culprit_mssql::columnstore_rowgroups::ColumnstoreSelection;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::CollectionStop;

use culprit_mssql::columnstore_rowgroups::{MssqlColumnstoreRowgroup, SOURCE as MSSQL_COLUMNSTORE_ROWGROUPS_SOURCE};
use culprit_mssql_portable::reports::columnstore::MssqlColumnstoreTarget;

pub fn columnstore_point_fits_source(point: &MssqlColumnstoreRowgroup, source: &CollectionDescription) -> bool {
    let Ok((context, target, index_type, _)) = qualified_columnstore_original(source) else { return false };
    point.fits_original(&context, target, index_type)
}

pub fn columnstore_rowgroup_header_is_valid(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ColumnstoreRowgroups))
        && matches!(snapshot.sources.as_slice(), [coverage]
            if culprit_mssql::columnstore_rowgroups::valid_coverage(coverage, snapshot.records))
}

/// No recursive call into CollectionDescription validation; the common partition owner uses this same guard.
pub fn columnstore_rowgroup_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    qualified_columnstore_original(source).map(|(context, _, _, _)| context)
}

pub(crate) fn qualified_columnstore_original(
    source: &CollectionDescription,
) -> Result<(NativeReadContext, &MssqlColumnstoreTarget, u8, &StateSourceCoverage)> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::ColumnstoreRowgroupsScope {
                target,
                index_type,
                database_writable,
            })),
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
    if source.source != MSSQL_COLUMNSTORE_ROWGROUPS_SOURCE
        || source.continuity != SourceContinuity::Unverified
        || !target.is_valid()
        || !matches!(*index_type, 5 | 6)
        || !columnstore_rowgroup_header_is_valid(snapshot)
        || !culprit_mssql::columnstore_rowgroups::rowgroup_owner_is_qualified(&context)
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let [coverage] = snapshot.sources.as_slice() else { return Err(culprit_model::locate_error!(invalid())) };
    Ok((context, target, *index_type, coverage))
}
fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
