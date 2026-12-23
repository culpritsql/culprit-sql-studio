use culprit_model::{Result, error_detail::CollectionStop};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::native_clock::{digest, valid_local_time};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct MssqlCatalogIndexColumn {
    pub index_column_id: u32,
    pub column_id: u32,
    pub name: String,
    pub key_ordinal: u32,
    pub descending: bool,
    pub included: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MssqlObjectIdentity {
    pub database_id: u32,
    pub object_id: u32,
    /// Native SQL Server datetime has no offset. No UTC instant is inferred from it.
    pub created_without_offset: String,
}
impl MssqlObjectIdentity {
    pub fn key(&self) -> Result<String> {
        serde_json::to_vec(self)
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
    pub fn is_valid(&self) -> bool {
        self.database_id > 0 && self.object_id > 0 && valid_local_time(&self.created_without_offset)
    }
}

#[cfg(test)]
mod tests;
