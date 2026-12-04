//! The full definition and app issue projection share the native constraint relation and flags.
use crate::{
    read::{boolean, integer, invalid_data, text},
    value::Rec,
};
use culprit_core::{Result, telemetry::*};
pub(crate) use culprit_mssql_knowledge::catalog::sql::check_constraint_relation_issues as issues_sql;

pub(crate) use culprit_mssql_knowledge::catalog::sql::check_constraints as select_sql;

#[cfg(test)]
pub(crate) fn decode(row: &Rec, limit: usize) -> Result<MssqlCheckConstraint> {
    decode_in(row, limit, crate::conn::standalone_owner().grammar())
}

pub(crate) fn decode_in(
    row: &Rec,
    limit: usize,
    grammar: &culprit_core::dialect::GrammarProfile,
) -> Result<MssqlCheckConstraint> {
    let narrow = |field| integer(row, field)?.try_into().map_err(|_| invalid_data());
    let constraint = MssqlCheckConstraint {
        identity: culprit_mssql_knowledge::catalog::object_identity(row, "object_id", "created_without_offset")?,
        schema: text(row, "constraint_schema")?,
        name: text(row, "name")?,
        modified_without_offset: text(row, "modified_without_offset")?,
        parent: culprit_mssql_knowledge::catalog::object_identity(row, "parent_id", "parent_created_without_offset")?,
        parent_schema: text(row, "parent_schema")?,
        parent_table: text(row, "parent_table")?,
        parent_column_id: narrow("parent_column_id")?,
        definition: crate::catalog_expression::decode(row, true, "definition", limit, grammar)?
            .ok_or_else(invalid_data)?,
        disabled: boolean(row, "is_disabled")?,
        trusted: !boolean(row, "is_not_trusted")?,
        not_for_replication: boolean(row, "is_not_for_replication")?,
        system_named: boolean(row, "is_system_named")?,
        uses_database_collation: boolean(row, "uses_database_collation")?,
    };
    if !constraint.is_valid() {
        return Err(invalid_data());
    }
    Ok(constraint)
}
#[cfg(test)]
pub(crate) mod tests;
