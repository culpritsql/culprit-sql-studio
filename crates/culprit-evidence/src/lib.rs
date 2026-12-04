//! Canonical warehouse evidence reading and immutable recovery authentication.
//! This crate has no collector, outbox, scheduler, source database or credential discovery dependency.
pub mod adapter_registration;
pub mod analytical;
#[doc(hidden)]
pub mod collection_activity;
pub mod collection_references;
pub mod delivery;

#[cfg(any(test, feature = "http-agent"))]
pub mod http_agent;
pub mod original_projection;
pub mod reader_contract;

#[cfg(test)]
mod adapter_registration_tests;
#[cfg(test)]
mod boundary_tests;
