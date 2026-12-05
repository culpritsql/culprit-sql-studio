//! One bounded native trigger reader for app metadata and background definitions. No trigger body is executed.
use crate::{
    read::{NativeRead, Parameter, ReadError, integer, invalid_data, optional_boolean, text},
    value::Rec,
};
use culprit_core::{Result, telemetry::*};

const MAX_APPLICATION_TRIGGERS: usize = 20_000;
pub(crate) use culprit_mssql_knowledge::catalog::sql::TriggerSelection as Selection;
pub(crate) use culprit_mssql_knowledge::catalog::sql::triggers as select_sql;

pub(crate) fn decode(row: &Rec) -> Result<MssqlDmlTrigger> {
    let database_id = integer(row, "database_id")?.try_into().map_err(|_| invalid_data())?;
    let required_bool = |name| optional_boolean(row, name)?.ok_or_else(invalid_data);
    let value = MssqlDmlTrigger {
        identity: MssqlObjectIdentity {
            database_id,
            object_id: integer(row, "object_id")?.try_into().map_err(|_| invalid_data())?,
            created_without_offset: crate::sql_time::native_time(&text(row, "created_without_offset")?)?,
        },
        parent: MssqlObjectIdentity {
            database_id,
            object_id: integer(row, "parent_id")?.try_into().map_err(|_| invalid_data())?,
            created_without_offset: crate::sql_time::native_time(&text(row, "parent_created_without_offset")?)?,
        },
        schema: text(row, "schema_name")?,
        name: text(row, "name")?,
        parent_schema: text(row, "parent_schema")?,
        parent_name: text(row, "parent_name")?,
        parent_type: text(row, "parent_type")?,
        native_type: text(row, "native_type")?,
        modified_without_offset: crate::sql_time::native_time(&text(row, "modified_without_offset")?)?,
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
pub(crate) async fn application(reader: &mut impl NativeRead) -> Result<Vec<MssqlDmlTrigger>> {
    let rows = reader
        .query(
            &select_sql(Selection::ActiveTables),
            vec![Parameter::Integer((MAX_APPLICATION_TRIGGERS + 1) as i64)],
            MAX_APPLICATION_TRIGGERS + 1,
        )
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > MAX_APPLICATION_TRIGGERS {
        return Err(CollectionStop::RowLimit.error());
    }
    let triggers = rows.iter().map(decode).collect::<Result<Vec<_>>>()?;
    if triggers.iter().any(|trigger| trigger.disabled || trigger.parent_type != "U") {
        return Err(invalid_data());
    }
    Ok(triggers)
}
#[cfg(test)]
pub(crate) mod tests;
