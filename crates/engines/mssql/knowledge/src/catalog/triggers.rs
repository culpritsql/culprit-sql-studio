//! Native DML trigger metadata. Unknown event properties never become observed false values.
use crate::row::{NativeRow, integer, invalid_data, optional_boolean, text};
use culprit_model::Result;
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlDmlTrigger {
    pub identity: MssqlObjectIdentity,
    pub parent: MssqlObjectIdentity,
    pub schema: String,
    pub name: String,
    pub parent_schema: String,
    pub parent_name: String,
    /// Native U (table) or V (view), and TR (SQL) or TA (CLR).
    pub parent_type: String,
    pub native_type: String,
    pub modified_without_offset: String,
    pub disabled: bool,
    pub instead_of: bool,
    pub not_for_replication: bool,
    pub insert_event: Option<bool>,
    pub delete_event: Option<bool>,
    pub update_event: Option<bool>,
}
impl MssqlDmlTrigger {
    pub fn event_metadata_complete(&self) -> bool {
        [self.insert_event, self.delete_event, self.update_event].iter().all(Option::is_some)
    }
    pub fn is_valid(&self) -> bool {
        self.identity.is_valid()
            && self.parent.is_valid()
            && self.identity.database_id == self.parent.database_id
            && self.identity.object_id != self.parent.object_id
            && [&self.schema, &self.name, &self.parent_schema, &self.parent_name]
                .iter()
                .all(|name| !name.is_empty() && name.len() <= 2048)
            && matches!(self.parent_type.as_str(), "U" | "V")
            && matches!(self.native_type.as_str(), "TR" | "TA")
            && culprit_model::time::valid_local_time(&self.modified_without_offset)
            && (!self.event_metadata_complete()
                || [self.insert_event, self.delete_event, self.update_event].contains(&Some(true)))
    }
}

impl MssqlDmlTrigger {
    pub fn decode(row: &NativeRow) -> Result<MssqlDmlTrigger> {
        let database_id = integer(row, "database_id")?.try_into().map_err(|_| invalid_data())?;
        let required_bool = |name| optional_boolean(row, name)?.ok_or_else(invalid_data);
        let value = MssqlDmlTrigger {
            identity: MssqlObjectIdentity {
                database_id,
                object_id: integer(row, "object_id")?.try_into().map_err(|_| invalid_data())?,
                created_without_offset: crate::sql_time::normalize_native_clock(
                    &text(row, "created_without_offset")?,
                    "0001",
                )?,
            },
            parent: MssqlObjectIdentity {
                database_id,
                object_id: integer(row, "parent_id")?.try_into().map_err(|_| invalid_data())?,
                created_without_offset: crate::sql_time::normalize_native_clock(
                    &text(row, "parent_created_without_offset")?,
                    "0001",
                )?,
            },
            schema: text(row, "schema_name")?,
            name: text(row, "name")?,
            parent_schema: text(row, "parent_schema")?,
            parent_name: text(row, "parent_name")?,
            parent_type: text(row, "parent_type")?,
            native_type: text(row, "native_type")?,
            modified_without_offset: crate::sql_time::normalize_native_clock(
                &text(row, "modified_without_offset")?,
                "0001",
            )?,
            disabled: required_bool("is_disabled")?,
            instead_of: required_bool("is_instead_of_trigger")?,
            not_for_replication: required_bool("is_not_for_replication")?,
            insert_event: optional_boolean(row, "insert_event")?,
            delete_event: optional_boolean(row, "delete_event")?,
            update_event: optional_boolean(row, "update_event")?,
        };
        if !value.is_valid() {
            return Err(invalid_data());
        }
        Ok(value)
    }
}
