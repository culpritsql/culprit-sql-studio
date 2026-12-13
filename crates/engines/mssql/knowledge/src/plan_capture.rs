//! SQL Server cache observations, their original evidence and optional Showplan interpretation.
pub mod cache;
mod evidence;
pub mod layout;
pub mod statistics;
pub use evidence::{DefinitionRead, OriginalStatementEvidence, PlanInputOrigin};

#[cfg(feature = "plan-codecs")]
mod codec;
#[cfg(feature = "plan-codecs")]
mod input;
#[cfg(feature = "plan-codecs")]
mod statement;

#[cfg(feature = "plan-codecs")]
pub use codec::{
    MssqlPlan, RetainedActualPlan, clear_unrecorded_times, finish, is_empty, parse, parse_cached_definition_plan,
    parse_native_statement, parse_retained_definition_plan, parse_statement_observed, scope, set_current_type_schema,
    statement_types,
};
#[cfg(feature = "plan-codecs")]
pub use input::{CachedInputContext, original_statement_evidence, parse_cached_statement};
#[cfg(feature = "plan-codecs")]
pub use statement::{native_statement_from_prefix, statement_from_prefix};
