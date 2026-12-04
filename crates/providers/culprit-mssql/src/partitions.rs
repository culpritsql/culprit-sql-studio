//! Bounded partition metadata, shared by the app and export. Raw converted values never enter serialized facts.
use crate::{
    catalog_expression,
    read::{NativeRead, Parameter, ReadError, boolean, integer, invalid_data, optional_integer, optional_text, text},
    value::Rec,
};
use culprit_core::{Result, telemetry::*};
const MAX_APPLICATION_BOUNDARIES: usize = 20_000;
pub(crate) use culprit_mssql_knowledge::catalog::sql::PartitionSelection as Selection;
pub(crate) struct Boundary {
    pub definition: MssqlPartitionBoundary,
    pub raw_display_value: Option<String>,
}
pub(crate) use culprit_mssql_knowledge::catalog::sql::partitions as select_sql;

#[cfg(test)]
pub(crate) fn decode(row: &Rec, maximum_bytes: usize) -> Result<Boundary> {
    decode_in(row, maximum_bytes, crate::conn::standalone_owner().grammar())
}

pub(crate) fn decode_in(
    row: &Rec,
    maximum_bytes: usize,
    grammar: &culprit_core::dialect::GrammarProfile,
) -> Result<Boundary> {
    let narrow = |field| integer(row, field)?.try_into().map_err(|_| invalid_data());
    let boundary_id =
        optional_integer(row, "boundary_id")?.map(|id| id.try_into().map_err(|_| invalid_data())).transpose()?;
    let definition = MssqlPartitionBoundary {
        table: MssqlObjectIdentity {
            database_id: narrow("database_id")?,
            object_id: narrow("object_id")?,
            created_without_offset: crate::sql_time::native_time(&text(row, "created_without_offset")?)?,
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
        function_created_without_offset: crate::sql_time::native_time(&text(row, "function_created_without_offset")?)?,
        function_modified_without_offset: crate::sql_time::native_time(&text(
            row,
            "function_modified_without_offset",
        )?)?,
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
        value_is_null: crate::read::optional_boolean(row, "value_is_null")?,
        native_value_type: optional_text(row, "native_value_type")?,
        native_value_sha256: optional_text(row, "native_value_sha256")?.map(|value| value.to_ascii_lowercase()),
        display_value: catalog_expression::decode_using(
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
pub(crate) async fn application(reader: &mut impl NativeRead) -> Result<Vec<Boundary>> {
    let rows = reader
        .query(
            &select_sql(Selection::BaseStorage, MAX_CATALOG_EXPRESSION_BYTES),
            vec![Parameter::Integer((MAX_APPLICATION_BOUNDARIES + 1) as i64)],
            MAX_APPLICATION_BOUNDARIES + 1,
        )
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > MAX_APPLICATION_BOUNDARIES {
        return Err(CollectionStop::RowLimit.error());
    }
    let values = rows
        .iter()
        .map(|row| decode_in(row, MAX_CATALOG_EXPRESSION_BYTES, reader.engine().grammar()))
        .collect::<Result<Vec<_>>>()?;
    for value in &values {
        if value.definition.index_id > 1 {
            return Err(invalid_data());
        }
        if let Some(expression) = &value.definition.display_value {
            catalog_expression::require_available(expression)?;
        }
    }
    Ok(values)
}
pub(crate) fn application_bound(boundary: &Boundary) -> Option<String> {
    boundary.definition.display_storage_option(boundary.raw_display_value.as_deref())
}

#[cfg(test)]
pub(crate) mod tests;
