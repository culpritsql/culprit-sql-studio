use crate::row::{NativeRow, boolean, integer, invalid_data, text};
use culprit_model::{EngineId, OwnerVisitor, OwnerWalkResult, Result};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlForeignKeyAction {
    NoAction,
    Cascade,
    SetNull,
    SetDefault,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlForeignKeyColumn {
    pub ordinal: u32,
    pub parent_column_id: u32,
    pub parent_column: String,
    pub referenced_column_id: u32,
    pub referenced_column: String,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID, validate = Self::validate_admission)]
pub struct MssqlForeignKey {
    pub identity: MssqlObjectIdentity,
    pub schema: String,
    pub name: String,
    pub modified_without_offset: String,
    pub parent: MssqlObjectIdentity,
    pub parent_schema: String,
    pub parent_table: String,
    pub referenced: MssqlObjectIdentity,
    pub referenced_schema: String,
    pub referenced_table: String,
    pub columns: Vec<MssqlForeignKeyColumn>,
    pub delete_action: MssqlForeignKeyAction,
    pub update_action: MssqlForeignKeyAction,
    pub disabled: bool,
    pub trusted: bool,
    pub not_for_replication: bool,
    pub system_named: bool,
}
impl MssqlForeignKey {
    fn validate_admission(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_integrity(self.is_valid())
    }

    pub fn is_valid(&self) -> bool {
        let name = |name: &str| !name.is_empty() && name.len() <= 2048;
        let mut parent_columns = std::collections::BTreeSet::new();
        let mut referenced_columns = std::collections::BTreeSet::new();
        self.identity.is_valid()
            && self.parent.is_valid()
            && self.referenced.is_valid()
            && self.identity.database_id == self.parent.database_id
            && self.identity.database_id == self.referenced.database_id
            && [
                &self.schema,
                &self.name,
                &self.parent_schema,
                &self.parent_table,
                &self.referenced_schema,
                &self.referenced_table,
            ]
            .into_iter()
            .all(|value| name(value))
            && culprit_model::time::valid_local_time(&self.modified_without_offset)
            && !self.columns.is_empty()
            && self.columns.len() <= 1024
            && self.columns.iter().enumerate().all(|(ordinal, column)| {
                column.ordinal as usize == ordinal + 1
                    && column.parent_column_id > 0
                    && column.referenced_column_id > 0
                    && name(&column.parent_column)
                    && name(&column.referenced_column)
                    && parent_columns.insert(column.parent_column_id)
                    && referenced_columns.insert(column.referenced_column_id)
            })
    }
}

fn action(value: i64) -> Result<MssqlForeignKeyAction> {
    match value {
        0 => Ok(MssqlForeignKeyAction::NoAction),
        1 => Ok(MssqlForeignKeyAction::Cascade),
        2 => Ok(MssqlForeignKeyAction::SetNull),
        3 => Ok(MssqlForeignKeyAction::SetDefault),
        _ => Err(invalid_data()),
    }
}

impl MssqlForeignKey {
    pub fn decode(row: &NativeRow) -> Result<MssqlForeignKey> {
        let identity = |object_id, created| super::object_identity(row, object_id, created);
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
}
