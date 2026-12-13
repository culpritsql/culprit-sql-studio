//! Bind the owner-defined content proofs to the original collection scope.
pub use culprit_mssql::plan_cache::definitions::MssqlCurrentTypeSchemaExt;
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
mod retained_tests;
#[cfg(test)]
mod type_schema;
