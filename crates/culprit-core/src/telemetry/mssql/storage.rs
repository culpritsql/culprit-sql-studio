//! Qualify a native file against the original storage snapshot.
use super::*;
use crate::telemetry::storage::storage_scope_fits_source;
pub use culprit_mssql::resources::files::{MssqlDatabaseFile, MssqlDatabaseFileProfile, StorageFileSizeBasis};

pub(crate) fn database_file_fits_source(file: &MssqlDatabaseFile, source: &CollectionDescription) -> bool {
    file.fits_target(&source.target) && storage_scope_fits_source(source, &file.observed_at, Some(&file.database))
}

pub(in crate::telemetry) fn database_file_observation<'a>(
    body: &'a crate::ObservationBody,
    target: &CollectionTarget,
) -> Option<(&'a str, Option<&'a str>)> {
    match body {
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlDatabaseFile(file),
        )) if file.fits_target(target) => Some((&file.observed_at, Some(file.database.as_str()))),
        _ => None,
    }
}

pub(in crate::telemetry) fn is_shared_tempdb_log_owner(context: &NativeReadContext) -> bool {
    context.has_qualified_local_owner()
        && matches!(
            (&context.target, &context.partition),
            (CollectionTarget::Shared(owner), SourcePartition::InstanceLocal { member: Some(member), .. })
                if owner.engine == crate::engine_ids::MSSQL
                    && owner.kind == SharedResourceKind::Instance
                    && owner == member
        )
}
