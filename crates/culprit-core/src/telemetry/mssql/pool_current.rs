//! Current pool-native visibility and anchor membership. Neither a pool incarnation nor historical membership.
use super::*;
use crate::telemetry::MssqlDataset;
mod native;
pub(crate) use native::pool_accepts_operational;
pub use native::{MssqlPoolOperationalRead, mssql_pool_operational_candidate};

pub use culprit_mssql::resources::pool::{
    MAX_MSSQL_POOL_MEMBERS, MAX_MSSQL_POOL_SCOPE_BYTES, MSSQL_POOL_CURRENT_SOURCE, MSSQL_POOL_OPERATIONAL_SOURCE,
    MSSQL_POOL_OPERATIONAL_SOURCES, MssqlPoolCurrentAuthority, MssqlPoolCurrentPoint, MssqlPoolNativeAuthority,
    MssqlPoolNativeLimitation, MssqlPoolNativeMember, MssqlPoolNativeScope, MssqlPoolScopeQualification,
    operational_qualification, settings,
};
pub(crate) fn pool_authority_matches_snapshot(
    authority: &MssqlPoolCurrentAuthority,
    snapshot: &StateSnapshotDescription,
) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == pool_dataset(authority)
        && authority.matches_read(
            &snapshot.sources,
            snapshot.records,
            &snapshot.observed_from,
            &snapshot.observed_until,
        )
}

fn pool_dataset(authority: &MssqlPoolCurrentAuthority) -> SnapshotDataset {
    if authority.native.is_some() {
        SnapshotDataset::Operational
    } else {
        SnapshotDataset::Mssql(MssqlDataset::WaitCounters)
    }
}

pub fn mssql_pool_current_authority(source: &CollectionDescription) -> Result<Option<&MssqlPoolCurrentAuthority>> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolCurrentScope { authority })),
    } = &source.observation
    else {
        if mssql_pool_operational_candidate(source) {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        return Ok(None);
    };
    let expected_source =
        if authority.native.is_some() { MSSQL_POOL_OPERATIONAL_SOURCE } else { MSSQL_POOL_CURRENT_SOURCE };
    if source.source != expected_source
        || source.partition != SourcePartition::Target
        || source.continuity != SourceContinuity::Unverified
        || source.target != CollectionTarget::Shared(authority.before.pool.clone())
        || !pool_authority_matches_snapshot(authority, snapshot)
    {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(Some(authority))
}
impl WaitCounterObservation {
    pub fn fits_source(&self, source: &CollectionDescription) -> bool {
        let authority = match mssql_pool_current_authority(source) {
            Ok(Some(authority)) => authority,
            Ok(None) => {
                return !(matches!(&source.target, CollectionTarget::Shared(pool) if pool.engine == crate::engine_ids::MSSQL && pool.kind == SharedResourceKind::Pool)
                    || source.target.engine() == crate::engine_ids::MSSQL
                        && self.scope == crate::MeasurementScope::Pool);
            }
            Err(_) => return false,
        };
        authority.before.scope_qualification() == MssqlPoolScopeQualification::Qualified
            && self.is_valid_for(crate::engine_ids::MSSQL)
            && self.source == crate::source_id::WAITS
            && self.scope == crate::MeasurementScope::Pool
            && self.reset == crate::ResetMarker::Unknown
    }
}

pub(in crate::telemetry) fn mssql_pool_current_rejects_operational(
    description: &CollectionDescription,
    header: &StateSnapshotDescription,
    row: &crate::Observation,
) -> bool {
    matches!(
        &description.observation,
        SourceObservation::Snapshot {
            header: None,
            scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlPoolCurrentScope { authority })),
            ..
        } if authority.native.is_some() && !pool_accepts_operational(authority, header, row)
    )
}

pub(in crate::telemetry) fn is_mssql_pool_shared_target(target: &CollectionTarget) -> bool {
    matches!(target, CollectionTarget::Shared(pool) if pool.engine == crate::engine_ids::MSSQL && pool.kind == SharedResourceKind::Pool)
}

pub(in crate::telemetry) fn is_mssql_pool_engine(engine: crate::EngineId) -> bool {
    engine == crate::engine_ids::MSSQL
}

#[cfg(test)]
mod tests;
