//! Collects, recovers and publishes native observations in the background. A host such as Workspace
//! supplies saved connections, their providers and approvals through [`collector_service::SourceHost`].

pub mod collector;
#[cfg(feature = "analytical-delivery")]
pub mod collector_service;

#[cfg(test)]
#[path = "../../../tests/support/capture_fixtures/mod.rs"]
pub mod capture_fixtures;
