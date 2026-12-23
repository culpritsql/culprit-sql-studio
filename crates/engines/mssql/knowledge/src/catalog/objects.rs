//! Native catalog dates are metadata observations; they do not establish a UTC change event or a removal.
use crate::row::{NativeRow, integer, invalid_data, optional_text, text};
use culprit_model::Result;
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlCatalogObject {
    pub identity: MssqlObjectIdentity,
    pub schema: String,
    pub name: String,
    pub native_type: String,
    pub modified_without_offset: String,
    /// A missing parent means the native parent_object_id is zero.
    pub parent_object_id: Option<u32>,
    pub parent_schema: Option<String>,
    pub parent_name: Option<String>,
}
impl MssqlCatalogObject {
    pub fn is_valid(&self) -> bool {
        self.identity.is_valid()
            && [&self.schema, &self.name].into_iter().all(|name| !name.is_empty() && name.len() <= 2048)
            && matches!(self.native_type.as_str(), "U" | "V" | "P" | "FN" | "IF" | "TF" | "TR")
            && culprit_model::time::valid_local_time(&self.modified_without_offset)
            && self.parent_object_id.is_none_or(|id| id > 0)
            && [&self.parent_schema, &self.parent_name]
                .into_iter()
                .flatten()
                .all(|name| !name.is_empty() && name.len() <= 2048)
            && (self.parent_object_id.is_some() || self.parent_schema.is_none() && self.parent_name.is_none())
    }
}

impl MssqlCatalogObject {
    pub fn decode(row: &NativeRow) -> Result<MssqlCatalogObject> {
        let parent = integer(row, "parent_object_id")?;
        let value = MssqlCatalogObject {
            identity: MssqlObjectIdentity {
                database_id: crate::row::narrow(integer(row, "database_id")?)?,
                object_id: crate::row::narrow(integer(row, "object_id")?)?,
                created_without_offset: crate::sql_time::normalize_native_clock(
                    &text(row, "created_without_offset")?,
                    "0001",
                )?,
            },
            schema: text(row, "schema_name")?,
            name: text(row, "name")?,
            native_type: text(row, "native_type")?,
            modified_without_offset: crate::sql_time::normalize_native_clock(
                &text(row, "modified_without_offset")?,
                "0001",
            )?,
            parent_object_id: (parent != 0).then(|| crate::row::narrow(parent)).transpose()?,
            parent_schema: optional_text(row, "parent_schema")?,
            parent_name: optional_text(row, "parent_name")?,
        };
        if !value.is_valid() {
            return Err(invalid_data());
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests;
