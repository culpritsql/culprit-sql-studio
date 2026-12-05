//! Partition membership and boundary direction are native facts; converted display text is not a lossless value.
use crate::row::{NativeRow, boolean, integer, invalid_data, optional_boolean, optional_integer, optional_text, text};
use culprit_model::{Result, catalog::CatalogExpression, plan::digest, valid_digest};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlPartitionBoundary {
    pub table: MssqlObjectIdentity,
    pub schema: String,
    pub table_name: String,
    /// Zero identifies a partitioned heap. Native index IDs do not establish a counter reset generation.
    pub index_id: u32,
    pub index_name: Option<String>,
    pub index_disabled: bool,
    pub index_hypothetical: bool,
    pub scheme_id: u32,
    pub scheme_name: String,
    pub function_id: u32,
    pub function_name: String,
    pub function_created_without_offset: String,
    pub function_modified_without_offset: String,
    pub fanout: u32,
    pub boundary_on_right: bool,
    pub parameter_id: u16,
    pub parameter_type_schema: String,
    pub parameter_type: String,
    pub parameter_system_type_id: u16,
    pub parameter_user_type_id: u32,
    pub parameter_maximum_bytes: u16,
    pub parameter_precision: u8,
    pub parameter_scale: u8,
    pub parameter_collation: Option<String>,
    /// None is an observed function with no boundaries. A native SQL NULL boundary has an ID and value_is_null=true.
    pub boundary_id: Option<u32>,
    pub value_is_null: Option<bool>,
    pub native_value_type: Option<String>,
    /// SHA-256 of SQL Server's native binary conversion; opaque and qualified by the recorded parameter type.
    /// Missing when no value exists or the native binary representation exceeds the hash input budget.
    pub native_value_sha256: Option<String>,
    /// SQL Server's converted diagnostic text, redacted with the existing partition-date policy.
    /// Native fingerprints detect changes hidden by display rounding or redaction.
    pub display_value: Option<CatalogExpression>,
}
impl MssqlPartitionBoundary {
    /// An observed non-NULL native value needs both its typed binary version and native type.
    pub fn value_identity_complete(&self) -> bool {
        self.value_is_null != Some(false) || self.native_value_sha256.is_some() && self.native_value_type.is_some()
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        serde_json::to_vec(&(
            &self.table,
            self.index_id,
            self.function_id,
            &self.function_created_without_offset,
            self.parameter_id,
            self.boundary_id,
        ))
        .map(|bytes| digest(&bytes))
        .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
    pub fn is_valid(&self) -> bool {
        let name = |name: &str| !name.is_empty() && name.len() <= 2048;
        self.table.is_valid()
            && [
                &self.schema,
                &self.table_name,
                &self.scheme_name,
                &self.function_name,
                &self.parameter_type_schema,
                &self.parameter_type,
            ]
            .iter()
            .all(|value| name(value))
            && self.index_name.as_deref().is_none_or(name)
            && (self.index_id == 0) == self.index_name.is_none()
            && self.scheme_id > 0
            && self.function_id > 0
            && self.fanout > 0
            && self.parameter_id > 0
            && self.parameter_system_type_id > 0
            && self.parameter_user_type_id > 0
            && self.parameter_maximum_bytes > 0
            && self.parameter_collation.as_deref().is_none_or(name)
            && culprit_model::time::valid_local_time(&self.function_created_without_offset)
            && culprit_model::time::valid_local_time(&self.function_modified_without_offset)
            && self.boundary_id.is_none_or(|id| id > 0 && id < self.fanout)
            && self.boundary_id.is_some() == self.value_is_null.is_some()
            && self.boundary_id.is_some() == self.display_value.is_some()
            && self.native_value_sha256.as_deref().is_none_or(valid_digest)
            && (self.value_is_null == Some(false) || self.native_value_sha256.is_none())
            && self.native_value_type.as_deref().is_none_or(name)
            && (self.value_is_null == Some(false) || self.native_value_type.is_none())
            && self.display_value.as_ref().is_none_or(CatalogExpression::is_valid)
            && (self.boundary_id.is_some() || self.fanout == 1)
    }
}

pub struct Boundary {
    pub definition: MssqlPartitionBoundary,
    pub raw_display_value: Option<String>,
}

impl Boundary {
    pub fn application_bound(&self) -> Option<String> {
        self.definition.display_storage_option(self.raw_display_value.as_deref())
    }
}

impl Boundary {
    pub fn decode(row: &NativeRow, maximum_bytes: usize, grammar: &culprit_model::GrammarProfile) -> Result<Boundary> {
        let narrow = |field| integer(row, field)?.try_into().map_err(|_| invalid_data());
        let boundary_id =
            optional_integer(row, "boundary_id")?.map(|id| id.try_into().map_err(|_| invalid_data())).transpose()?;
        let definition = MssqlPartitionBoundary {
            table: MssqlObjectIdentity {
                database_id: narrow("database_id")?,
                object_id: narrow("object_id")?,
                created_without_offset: crate::sql_time::normalize_native_clock(
                    &text(row, "created_without_offset")?,
                    "0001",
                )?,
            },
            schema: text(row, "schema_name")?,
            table_name: text(row, "table_name")?,
            index_id: narrow("index_id")?,
            index_name: optional_text(row, "index_name")?,
            index_disabled: boolean(row, "index_disabled")?,
            index_hypothetical: boolean(row, "index_hypothetical")?,
            scheme_id: narrow("scheme_id")?,
            scheme_name: text(row, "scheme_name")?,
            function_id: narrow("function_id")?,
            function_name: text(row, "function_name")?,
            function_created_without_offset: crate::sql_time::normalize_native_clock(
                &text(row, "function_created_without_offset")?,
                "0001",
            )?,
            function_modified_without_offset: crate::sql_time::normalize_native_clock(
                &text(row, "function_modified_without_offset")?,
                "0001",
            )?,
            fanout: narrow("fanout")?,
            boundary_on_right: boolean(row, "boundary_value_on_right")?,
            parameter_id: integer(row, "parameter_id")?.try_into().map_err(|_| invalid_data())?,
            parameter_type_schema: text(row, "parameter_type_schema")?,
            parameter_type: text(row, "parameter_type")?,
            parameter_system_type_id: integer(row, "system_type_id")?.try_into().map_err(|_| invalid_data())?,
            parameter_user_type_id: narrow("user_type_id")?,
            parameter_maximum_bytes: integer(row, "max_length")?.try_into().map_err(|_| invalid_data())?,
            parameter_precision: integer(row, "precision")?.try_into().map_err(|_| invalid_data())?,
            parameter_scale: integer(row, "scale")?.try_into().map_err(|_| invalid_data())?,
            parameter_collation: optional_text(row, "collation_name")?,
            boundary_id,
            value_is_null: optional_boolean(row, "value_is_null")?,
            native_value_type: optional_text(row, "native_value_type")?,
            native_value_sha256: optional_text(row, "native_value_sha256")?.map(|value| value.to_ascii_lowercase()),
            display_value: super::expression::decode_using(
                row,
                boundary_id.is_some(),
                "boundary",
                maximum_bytes,
                |raw, maximum| CatalogExpression::partition_bound_for_grammar(raw, grammar, maximum),
            )?,
        };
        if !definition.is_valid() {
            return Err(invalid_data());
        }
        Ok(Boundary { definition, raw_display_value: optional_text(row, "boundary_value")? })
    }
}
