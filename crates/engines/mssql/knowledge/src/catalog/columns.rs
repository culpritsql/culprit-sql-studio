//! Column identities belong to a native table generation; expressions never carry unredacted literals.
use crate::row::{NativeRow, boolean, integer, invalid_data, optional_text, signed_integer, text};
use culprit_model::{Result, catalog::CatalogExpression, plan::digest};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlColumnDefinition {
    pub table: MssqlObjectIdentity,
    pub schema: String,
    pub table_name: String,
    pub column_id: u32,
    pub name: String,
    pub table_modified_without_offset: String,
    pub user_type_id: u32,
    pub system_type_id: u32,
    pub type_schema: String,
    pub type_name: String,
    /// Native bytes, including -1 for an unbounded SQL type.
    pub max_length: i32,
    pub precision: u8,
    pub scale: u8,
    pub nullable: bool,
    pub identity: bool,
    pub computed: Option<CatalogExpression>,
    pub default: Option<CatalogExpression>,
    pub collation: Option<String>,
}
impl MssqlColumnDefinition {
    pub fn key(&self) -> Result<String> {
        serde_json::to_vec(&(&self.table, self.column_id))
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
    pub fn is_valid(&self) -> bool {
        self.table.is_valid()
            && self.column_id > 0
            && self.user_type_id > 0
            && self.system_type_id > 0
            && [&self.schema, &self.table_name, &self.name, &self.type_schema, &self.type_name]
                .into_iter()
                .all(|name| !name.is_empty() && name.len() <= 2048)
            && self.max_length >= -1
            && self.max_length <= i16::MAX as i32
            && self.collation.as_ref().is_none_or(|value| !value.is_empty() && value.len() <= 2048)
            && [&self.computed, &self.default].into_iter().flatten().all(|value| value.is_valid())
            && culprit_model::time::valid_local_time(&self.table_modified_without_offset)
    }
}

pub struct NativeColumn {
    pub definition: MssqlColumnDefinition,
    default_sql: Option<String>,
}

impl NativeColumn {
    pub fn project(self) -> Result<culprit_model::catalog::ColumnInfo> {
        if let Some(default) = &self.definition.default {
            super::expression::require_available(default)?;
        }
        Ok(self.definition.into_column_info(self.default_sql))
    }
}

impl NativeColumn {
    pub fn decode(row: &NativeRow, limit: usize, grammar: &culprit_model::GrammarProfile) -> Result<NativeColumn> {
        let narrow = |field| integer(row, field)?.try_into().map_err(|_| invalid_data());
        let default_present = integer(row, "default_object_id")? > 0;
        let definition = MssqlColumnDefinition {
            table: super::object_identity(row, "object_id", "created_without_offset")?,
            schema: text(row, "schema_name")?,
            table_name: text(row, "table_name")?,
            name: text(row, "column_name")?,
            column_id: narrow("column_id")?,
            table_modified_without_offset: text(row, "modified_without_offset")?,
            user_type_id: narrow("user_type_id")?,
            system_type_id: narrow("system_type_id")?,
            type_schema: text(row, "type_schema")?,
            type_name: text(row, "type_name")?,
            max_length: signed_integer(row, "max_length")?.try_into().map_err(|_| invalid_data())?,
            precision: integer(row, "precision")?.try_into().map_err(|_| invalid_data())?,
            scale: integer(row, "scale")?.try_into().map_err(|_| invalid_data())?,
            nullable: boolean(row, "is_nullable")?,
            identity: boolean(row, "is_identity")?,
            default: super::expression::decode(row, default_present, "default", limit, grammar)?,
            computed: super::expression::decode(row, boolean(row, "is_computed")?, "computed", limit, grammar)?,
            collation: optional_text(row, "collation_name")?,
        };
        if !definition.is_valid() {
            return Err(invalid_data());
        }
        Ok(NativeColumn { definition, default_sql: optional_text(row, "default_value")? })
    }
}
