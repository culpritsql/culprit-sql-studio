//! Bind the owner-defined content proofs to the original collection scope.
use super::*;
pub use culprit_mssql::plan_cache::definitions::{
    MAX_MSSQL_CURRENT_TYPE_COLUMNS, MAX_MSSQL_CURRENT_TYPE_INDEX_COLUMNS, MAX_MSSQL_CURRENT_TYPE_INDEXES,
    MAX_MSSQL_CURRENT_TYPE_PARAMETERS, MAX_MSSQL_CURRENT_TYPE_SCHEMA_BYTES, MAX_MSSQL_CURRENT_TYPES,
    MssqlCurrentTableType, MssqlCurrentTypeColumn, MssqlCurrentTypeIndex, MssqlCurrentTypeModule,
    MssqlCurrentTypeParameter, MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaExt, MssqlCurrentTypeSchemaStatus,
};
pub use culprit_mssql::plan_cache::definitions::{
    MAX_MSSQL_PARAMETER_CONTEXT_BYTES, MssqlCachedDefinition, MssqlCachedPayload, MssqlModuleParameters,
    MssqlParameterContextProof, MssqlRetainedPlanDefinition,
};
pub(in crate::telemetry) mod binding;
mod parameter_context;
pub use parameter_context::{
    bind_retained_parameter_context, parameter_context_matches_source, source_supports_parameter_context,
};
#[cfg(test)]
mod module_parameters;
#[cfg(test)]
mod retained_tests;
#[cfg(test)]
mod type_schema;
