//! A current pool anchor proves a bounded native population, never a portable compute/pool incarnation.
//! Native counter scope is retained: an engine-instance clerk/scheduler is not a selected database allocation.
use super::{
    CollectionDescription, MssqlPoolCurrentAuthority, Observation, SharedResourceKind, SnapshotDataset,
    mssql_pool_current_authority, pool_authority_matches_snapshot,
};
use std::collections::BTreeSet;

pub(crate) fn pool_accepts_operational(
    authority: &MssqlPoolCurrentAuthority,
    snapshot: &StateSnapshotDescription,
    row: &crate::Observation,
) -> bool {
    let Some(native) = authority.native.as_deref() else {
        return false;
    };
    let Some((_, members)) = native.before.observed() else {
        return false;
    };
    if !pool_authority_matches_snapshot(authority, snapshot) || !row.is_valid() {
        return false;
    }
    match (&row.body, row.source.as_str()) {
        (crate::ObservationBody::CounterSet(sample), source) => authority.accepts_counter_set(source, sample),
        (crate::ObservationBody::OperationalSpace(space), crate::source_id::TEMP_CAPACITY) => {
            space.population == StoragePopulation::SharedTempdbDataFiles
                && space.kind == crate::FileKind::Temp
                && space.scope == crate::FileScope::Server
                && space.database.is_none()
                && space.native_name.is_none()
                && ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)
                    .is_some_and(|bounds| bounds.contains(&space.observed_at))
        }
        (
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FileIo(file))),
            crate::source_id::FILE_LATENCY,
        ) => {
            (file.scope == crate::FileScope::Database
                && members.iter().any(|member| {
                    file.native_database_id == member.database_id.to_string()
                        && file.database.as_deref().is_none_or(|name| name == member.database_name)
                })
                || authority.before.native_tier.as_deref() == Some("Hyperscale")
                    && file.scope == crate::FileScope::Server
                    && file.native_database_id == "0"
                    && file.context.read == crate::IoAccounting::CachePage
                    && file.context.replica_id.is_none())
                && file.reset == crate::ResetMarker::Unknown
        }
        _ => false,
    }
}

/// Same native read projection for an opt-in ordinary scan and a completed collector original. No capture is invented.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct MssqlPoolOperationalRead {
    pub source: CollectionDescription,
    pub observations: Vec<crate::Observation>,
}
impl MssqlPoolOperationalRead {
    pub fn is_valid(&self) -> bool {
        let Ok(Some(authority)) = mssql_pool_current_authority(&self.source) else {
            return false;
        };
        let Some(snapshot) = self.source.observation.snapshot() else {
            return false;
        };
        if authority.native.is_none() || self.observations.len() != snapshot.records as usize {
            return false;
        }
        let mut keys = BTreeSet::new();
        self.observations
            .iter()
            .all(|row| pool_accepts_operational(authority, snapshot, row) && keys.insert((&row.source, &row.key)))
            && snapshot.sources.iter().all(|source| {
                self.observations.iter().filter(|row| row.source == source.source).count() == source.records as usize
            })
    }
}

pub fn mssql_pool_operational_candidate(source: &CollectionDescription) -> bool {
    matches!(&source.target, CollectionTarget::Shared(pool) if pool.engine == crate::engine_ids::MSSQL && pool.kind == SharedResourceKind::Pool)
        && source.observation.snapshot().is_some_and(|snapshot| snapshot.dataset == SnapshotDataset::Operational)
}
