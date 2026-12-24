//! SQL Server cache observations, their original evidence and optional Showplan interpretation.
pub mod cache;
mod evidence;
pub mod layout;
mod statement;
mod stored;
pub use evidence::{DefinitionRead, OriginalStatementEvidence, PlanInputOrigin};
pub use statement::{native_statement_from_prefix, statement_from_prefix};
pub use stored::StoredStatement;

#[cfg(feature = "plan-codecs")]
mod codec;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(feature = "plan-codecs")]
mod input;

#[cfg(feature = "plan-codecs")]
pub use codec::{
    MssqlPlan, RetainedActualPlan, clear_unrecorded_times, finish, is_empty, parse, parse_cached_definition_plan,
    parse_native_statement, parse_retained_definition_plan, parse_statement_observed, runtime_input_pair, scope,
    set_current_type_schema, statement_types,
};
#[cfg(feature = "plan-codecs")]
pub use input::{CachedInputContext, original_statement_evidence, parse_cached_statement};

#[cfg(test)]
mod tests;
