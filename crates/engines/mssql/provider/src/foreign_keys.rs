//! Native foreign keys retain ordered column identities and flags before projection into app relationships.
use crate::{
    read::{NativeRead, Parameter, ReadError, boolean, integer, invalid_data, text},
    value::Rec,
};
use culprit_core::{ForeignKey, Result, telemetry::*};

const MAX_APPLICATION_KEYS: usize = 10_000;
pub(crate) use culprit_mssql_knowledge::catalog::sql::foreign_key_relation_issues as issues_sql;

pub(crate) use culprit_mssql_knowledge::catalog::sql::foreign_keys as select_sql;

fn action(value: i64) -> Result<MssqlForeignKeyAction> {
    match value {
        0 => Ok(MssqlForeignKeyAction::NoAction),
        1 => Ok(MssqlForeignKeyAction::Cascade),
        2 => Ok(MssqlForeignKeyAction::SetNull),
        3 => Ok(MssqlForeignKeyAction::SetDefault),
        _ => Err(invalid_data()),
    }
}

pub(crate) fn decode(row: &Rec) -> Result<MssqlForeignKey> {
    let identity = |object_id, created| culprit_mssql_knowledge::catalog::object_identity(row, object_id, created);
    let columns = serde_json::from_str(&text(row, "column_pairs")?).map_err(|_| invalid_data())?;
    let key = MssqlForeignKey {
        identity: identity("object_id", "created_without_offset")?,
        schema: text(row, "constraint_schema")?,
        name: text(row, "name")?,
        modified_without_offset: text(row, "modified_without_offset")?,
        parent: identity("parent_id", "parent_created_without_offset")?,
        parent_schema: text(row, "parent_schema")?,
        parent_table: text(row, "parent_table")?,
        referenced: identity("referenced_id", "referenced_created_without_offset")?,
        referenced_schema: text(row, "referenced_schema")?,
        referenced_table: text(row, "referenced_table")?,
        columns,
        delete_action: action(integer(row, "delete_action")?)?,
        update_action: action(integer(row, "update_action")?)?,
        disabled: boolean(row, "is_disabled")?,
        trusted: !boolean(row, "is_not_trusted")?,
        not_for_replication: boolean(row, "is_not_for_replication")?,
        system_named: boolean(row, "is_system_named")?,
    };
    if !key.is_valid() {
        return Err(invalid_data());
    }
    Ok(key)
}
pub(crate) async fn application<R: NativeRead>(reader: &mut R) -> Result<Vec<ForeignKey>> {
    let rows = reader
        .query(&select_sql(), vec![Parameter::Integer((MAX_APPLICATION_KEYS + 1) as i64)], MAX_APPLICATION_KEYS + 1)
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > MAX_APPLICATION_KEYS {
        return Err(CollectionStop::RowLimit.error());
    }
    rows.iter().map(|row| decode(row).map(MssqlForeignKey::into_foreign_key)).collect()
}
#[cfg(test)]
pub(crate) mod tests;
