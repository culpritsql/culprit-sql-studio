//! Portable SQL Server policy. Native reads and connection setup live above this crate.

use culprit_model::EngineId;

pub mod advice_fragments;
#[cfg(feature = "native-profile")]
mod brief_rules;
mod calls;
mod captured_parameters;
mod dialect;
mod handle;
mod hints;
#[cfg(feature = "native-profile")]
pub mod index_builds;
pub mod object_changes;
mod parameter_list;
pub mod plan;
mod profile;
pub mod query_store_advice;
pub mod redirect;
pub mod refused_batch;
pub mod run_end;
mod server_address;
#[cfg(feature = "native-profile")]
mod signal_rules;
#[cfg(not(target_arch = "wasm32"))]
mod sql_helpers;
mod statement_markers;
pub use handle::{Handle, is_batch};
pub use statement_markers::mark_mssql_statements;

#[cfg(feature = "native-profile")]
pub use brief_rules::{BRIEF_RULES, TOTAL_WAIT_METRICS};
#[cfg(feature = "native-profile")]
pub use dialect::maintenance_command;
pub use dialect::{
    GRAMMAR, filter_grammar, mssql_statement_keywords, mssql_statistics_target_for_readings,
    quote_event_session_identifier, quote_unicode_string,
};
pub use profile::{PLAN_POLICY, PRIMARY_PRODUCT, PROFILE};
#[cfg(not(target_arch = "wasm32"))]
pub use sql_helpers::mssql_statistics_target;

pub const ID: EngineId = EngineId::from_static("mssql");

/// SQL Server datetime2 projection without offset (at most seven fractional digits),
/// excluding the 1900-01-01 prelogin sentinel.
pub fn is_established_login_time(value: &str) -> bool {
    (19..=27).contains(&value.len()) && culprit_model::time::valid_local_time(value) && !value.starts_with("1900-01-01")
}

#[cfg(not(target_arch = "wasm32"))]
pub mod reports;

#[cfg(not(target_arch = "wasm32"))]
pub mod capture;
