//! Current pool-native visibility and anchor membership. Neither a pool incarnation nor historical membership.
use super::{CollectionDescription, Result, SnapshotDataset};
use crate::telemetry::{SourceObservation, StateSnapshotDescription};
#[cfg(test)]
use culprit_model::identity::SharedResourceKind;
use culprit_mssql::resources::pool::{is_mssql_pool_shared_target, requires_pool_wait_authority};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::CollectionStop;
use culprit_protocol::wait_semantics::WaitCounterObservation;
mod native;
pub use native::MssqlPoolOperationalRead;
pub(crate) use native::pool_accepts_operational;

pub use culprit_mssql::resources::pool::{
    MAX_MSSQL_POOL_MEMBERS, MAX_MSSQL_POOL_SCOPE_BYTES, MSSQL_POOL_CURRENT_SOURCE, MSSQL_POOL_OPERATIONAL_SOURCE,
    MSSQL_POOL_OPERATIONAL_SOURCES, MssqlPoolCurrentAuthority, MssqlPoolCurrentPoint, MssqlPoolNativeAuthority,
    MssqlPoolNativeLimitation, MssqlPoolNativeMember, MssqlPoolNativeScope, MssqlPoolScopeQualification,
    operational_qualification,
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
        if source.requires_operational_scope() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        return Ok(None);
    };
    if !authority.matches_original(&source.target, &source.source, &source.partition, &source.continuity)
        || !pool_authority_matches_snapshot(authority, snapshot)
    {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(Some(authority))
}
impl crate::telemetry::WaitCounterBinding for WaitCounterObservation {
    fn is_valid_for(&self, engine: culprit_model::EngineId) -> bool {
        self.is_valid()
            && self.mechanism == crate::engines::native_spec_for_id(&engine).native_wait_mechanism(&self.wait_type)
    }

    fn fits_source(&self, source: &CollectionDescription) -> bool {
        let authority = match mssql_pool_current_authority(source) {
            Ok(Some(authority)) => authority,
            Ok(None) => {
                return !(is_mssql_pool_shared_target(&source.target)
                    || requires_pool_wait_authority(&source.target.engine(), self.scope));
            }
            Err(_) => return false,
        };
        authority.accepts_wait_counter(&self.source, self.scope, &self.reset)
            && self.is_valid_for(culprit_portable_roster::engine_ids::MSSQL)
    }
}

#[cfg(test)]
mod tests;
