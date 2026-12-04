//! One bounded catalog projection supplies app columns and versioned export definitions.
use crate::{
    read::{NativeRead, Parameter, ReadError, boolean, integer, invalid_data, optional_text, signed_integer, text},
    value::Rec,
};
use culprit_core::{ColumnInfo, Result, telemetry::*};

const APPLICATION_COLUMNS: usize = 10_000;
pub(crate) use culprit_mssql_knowledge::catalog::sql::columns as select_sql;

pub(crate) struct NativeColumn {
    pub definition: MssqlColumnDefinition,
    default_sql: Option<String>,
}

#[cfg(test)]
pub(crate) fn decode(row: &Rec, limit: usize) -> Result<NativeColumn> {
    decode_in(row, limit, crate::conn::standalone_owner().grammar())
}

pub(crate) fn decode_in(
    row: &Rec,
    limit: usize,
    grammar: &culprit_core::dialect::GrammarProfile,
) -> Result<NativeColumn> {
    let narrow = |field| integer(row, field)?.try_into().map_err(|_| invalid_data());
    let default_present = integer(row, "default_object_id")? > 0;
    let definition = MssqlColumnDefinition {
        table: culprit_mssql_knowledge::catalog::object_identity(row, "object_id", "created_without_offset")?,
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
        default: crate::catalog_expression::decode(row, default_present, "default", limit, grammar)?,
        computed: crate::catalog_expression::decode(row, boolean(row, "is_computed")?, "computed", limit, grammar)?,
        collation: optional_text(row, "collation_name")?,
    };
    if !definition.is_valid() {
        return Err(invalid_data());
    }
    Ok(NativeColumn { definition, default_sql: optional_text(row, "default_value")? })
}

pub(crate) async fn application<R: NativeRead>(reader: &mut R) -> Result<Vec<ColumnInfo>> {
    let rows = reader
        .query(
            &select_sql(MAX_CATALOG_EXPRESSION_BYTES),
            vec![Parameter::Integer((APPLICATION_COLUMNS + 1) as i64)],
            APPLICATION_COLUMNS + 1,
        )
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > APPLICATION_COLUMNS {
        return Err(CollectionStop::RowLimit.error());
    }
    rows.iter()
        .map(|row| {
            decode_in(row, MAX_CATALOG_EXPRESSION_BYTES, reader.engine().grammar()).and_then(NativeColumn::project)
        })
        .collect()
}
impl NativeColumn {
    fn project(self) -> Result<ColumnInfo> {
        if let Some(default) = &self.definition.default {
            crate::catalog_expression::require_available(default)?;
        }
        Ok(self.definition.into_column_info(self.default_sql))
    }
}

#[cfg(test)]
pub(crate) mod tests;
