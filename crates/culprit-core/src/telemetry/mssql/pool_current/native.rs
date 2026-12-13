//! A current pool anchor proves a bounded native population, never a portable compute/pool incarnation.
//! Native counter scope is retained: an engine-instance clerk/scheduler is not a selected database allocation.
#[cfg(test)]
export_bindings!(MssqlPoolOperationalRead,);

use super::{CollectionDescription, mssql_pool_current_authority};
use crate::telemetry::StateSnapshotDescription;
use culprit_model::ObservationBounds;
use culprit_mssql::resources::pool::MssqlPoolCurrentAuthority;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub(crate) fn pool_accepts_operational(
    authority: &MssqlPoolCurrentAuthority,
    snapshot: &StateSnapshotDescription,
    row: &crate::Observation,
) -> bool {
    authority.matches_snapshot(snapshot) && accepts_row(authority, snapshot, row)
}

fn accepts_row(
    authority: &MssqlPoolCurrentAuthority,
    snapshot: &StateSnapshotDescription,
    row: &crate::Observation,
) -> bool {
    let Some(native) = authority.native.as_deref() else {
        return false;
    };
    if native.before.observed().is_none() || !row.is_valid() {
        return false;
    }
    match (&row.body, row.source.as_str()) {
        (crate::ObservationBody::CounterSet(sample), source) => authority.accepts_counter_set(source, sample),
        (crate::ObservationBody::OperationalSpace(space), crate::source_id::TEMP_CAPACITY) => {
            ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)
                .is_some_and(|bounds| authority.accepts_tempdb_capacity(space, &bounds))
        }
        (
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FileIo(file))),
            crate::source_id::FILE_LATENCY,
        ) => authority.accepts_file_io(file),
        _ => false,
    }
}

/// Same native read projection for an opt-in ordinary scan and a completed collector original. No capture is invented.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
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
        Self::accepts(authority, snapshot, &self.observations, true)
    }

    pub(crate) fn accepts<'a>(
        authority: &MssqlPoolCurrentAuthority,
        snapshot: &StateSnapshotDescription,
        rows: impl IntoIterator<Item = &'a crate::Observation>,
        complete: bool,
    ) -> bool {
        if authority.native.is_none() || !authority.matches_snapshot(snapshot) {
            return false;
        }
        let keys = rows.into_iter().map(|row| {
            if !accepts_row(authority, snapshot, row) {
                return Err(culprit_model::locate_error!(culprit_protocol::CollectionStop::InvalidPage.error()));
            }
            Ok((row.source.as_str(), row.key.as_str()))
        });
        culprit_protocol::captured_snapshot::population::validate(&snapshot.sources, complete, keys, None).is_ok()
    }
}
