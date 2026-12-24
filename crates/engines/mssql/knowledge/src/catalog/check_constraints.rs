//! CHECK definitions retain native trust and disablement flags, independent of rendered findings.
use crate::row::{NativeRow, boolean, integer, invalid_data, text};
use culprit_model::Result;
use culprit_model::catalog::CatalogExpression;
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlCheckConstraint {
    pub identity: MssqlObjectIdentity,
    pub schema: String,
    pub name: String,
    pub modified_without_offset: String,
    pub parent: MssqlObjectIdentity,
    pub parent_schema: String,
    pub parent_table: String,
    /// Zero denotes a table constraint; a positive ID denotes a column constraint.
    pub parent_column_id: u32,
    pub definition: CatalogExpression,
    pub disabled: bool,
    pub trusted: bool,
    pub not_for_replication: bool,
    pub system_named: bool,
    pub uses_database_collation: bool,
}
impl MssqlCheckConstraint {
    pub fn is_valid(&self) -> bool {
        self.identity.is_valid()
            && self.parent.is_valid()
            && self.identity.database_id == self.parent.database_id
            && [&self.schema, &self.name, &self.parent_schema, &self.parent_table]
                .into_iter()
                .all(|name| !name.is_empty() && name.len() <= 2048)
            && culprit_model::time::valid_local_time(&self.modified_without_offset)
            && self.definition.is_valid()
    }
}

impl MssqlCheckConstraint {
    pub fn decode(
        row: &NativeRow,
        limit: usize,
        grammar: &culprit_model::GrammarProfile,
    ) -> Result<MssqlCheckConstraint> {
        let narrow = |field| crate::row::narrow(integer(row, field)?);
        let constraint = MssqlCheckConstraint {
            identity: super::object_identity(row, "object_id", "created_without_offset")?,
            schema: text(row, "constraint_schema")?,
            name: text(row, "name")?,
            modified_without_offset: text(row, "modified_without_offset")?,
            parent: super::object_identity(row, "parent_id", "parent_created_without_offset")?,
            parent_schema: text(row, "parent_schema")?,
            parent_table: text(row, "parent_table")?,
            parent_column_id: narrow("parent_column_id")?,
            definition: super::expression::decode(row, true, "definition", limit, grammar)?.ok_or_else(invalid_data)?,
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
}

#[cfg(test)]
mod tests;
