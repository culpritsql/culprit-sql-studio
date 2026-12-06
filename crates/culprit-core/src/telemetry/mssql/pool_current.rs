//! Current pool-native visibility and anchor membership. Neither a pool incarnation nor historical membership.
use super::{
    CollectionDescription, MSSQL_POOL_CURRENT_SOURCE, MSSQL_POOL_OPERATIONAL_SOURCE, MssqlPoolCurrentAuthority,
    MssqlPoolScopeQualification, Observation, Result, SharedResourceKind, SnapshotDataset,
    mssql_pool_operational_candidate, pool_accepts_operational,
};
use crate::telemetry::MssqlDataset;
use culprit_mssql::resources::pool::{is_mssql_pool_shared_target, requires_pool_wait_authority};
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
    if !authority.matches_original(&source.target, &source.source, &source.partition, &source.continuity)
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
                return !(is_mssql_pool_shared_target(&source.target)
                    || requires_pool_wait_authority(&source.target.engine(), self.scope));
            }
            Err(_) => return false,
        };
        authority.accepts_wait_counter(&self.source, self.scope, &self.reset)
            && self.is_valid_for(crate::engine_ids::MSSQL)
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

#[cfg(test)]
mod tests;
