//! Bind the portable current catalog metadata to the authenticated native statement.

use super::{CachedStatementContext, MssqlModuleParameters};
pub use culprit_mssql_portable::plan::{
    MAX_MSSQL_CURRENT_TYPE_COLUMNS, MAX_MSSQL_CURRENT_TYPE_INDEX_COLUMNS, MAX_MSSQL_CURRENT_TYPE_INDEXES,
    MAX_MSSQL_CURRENT_TYPE_PARAMETERS, MAX_MSSQL_CURRENT_TYPE_SCHEMA_BYTES, MAX_MSSQL_CURRENT_TYPES,
    MssqlCurrentTableType, MssqlCurrentTypeColumn, MssqlCurrentTypeIndex, MssqlCurrentTypeModule,
    MssqlCurrentTypeParameter, MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaStatus,
};

pub trait MssqlCurrentTypeSchemaExt {
    fn is_valid_for(&self, context: &CachedStatementContext, original: Option<&MssqlModuleParameters>) -> bool;
}

impl MssqlCurrentTypeSchemaExt for MssqlCurrentTypeSchema {
    fn is_valid_for(&self, context: &CachedStatementContext, original: Option<&MssqlModuleParameters>) -> bool {
        if !context.is_valid() {
            return false;
        }
        if self.status != MssqlCurrentTypeSchemaStatus::Available {
            return self.is_valid();
        }
        let Some(original) = original.filter(|original| original.is_valid_for(context)) else { return false };
        self.matches_module(original.database_id, original.object_id as u32, &original.table_parameters)
    }
}

#[cfg(all(test, feature = "telemetry"))]
pub(crate) mod tests;
