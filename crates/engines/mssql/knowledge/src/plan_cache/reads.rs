//! Bounded plan-cache projections, shared identity checks and native payload decoding.
#[cfg(feature = "plan-codecs")]
pub mod actual;
pub mod advice;
#[cfg(feature = "plan-codecs")]
pub mod cache_entry_memory;
#[cfg(feature = "plan-codecs")]
pub mod cached_definitions;
pub mod cached_payload;
pub mod cached_runtime;
pub mod cached_statements;
#[cfg(feature = "plan-codecs")]
pub mod capture;
pub mod grants;
pub mod relational_inputs;
#[cfg(feature = "plan-codecs")]
pub mod retained_definitions;
pub mod summary;
