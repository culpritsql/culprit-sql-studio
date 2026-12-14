//! Current pool-native visibility and anchor membership. Neither a pool incarnation nor historical membership.
use super::{CollectionDescription, Result};
use crate::telemetry::SourceObservation;
#[cfg(test)]
use culprit_model::identity::SharedResourceKind;
use culprit_mssql::resources::pool::{is_mssql_pool_shared_target, requires_pool_wait_authority};
use culprit_protocol::CollectionStop;
use culprit_protocol::wait_semantics::WaitCounterObservation;

use culprit_mssql::resources::pool::MssqlPoolCurrentAuthority;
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
        || !authority.matches_snapshot(snapshot)
    {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(Some(authority))
}
pub(crate) fn mssql_wait_counter_fits_source(row: &WaitCounterObservation, source: &CollectionDescription) -> bool {
    if source.target.engine() != culprit_mssql::ID || source.wait_counter_header().is_none() {
        return false;
    }
    let authority = match mssql_pool_current_authority(source) {
        Ok(Some(authority)) => authority,
        Ok(None) => {
            return !(is_mssql_pool_shared_target(&source.target)
                || requires_pool_wait_authority(&source.target.engine(), row.scope));
        }
        Err(_) => return false,
    };
    authority.accepts_wait_counter(&row.source, row.scope, &row.reset)
        && crate::telemetry::WaitCounterBinding::is_valid_for(row, culprit_mssql::ID)
}

#[cfg(test)]
mod tests;
