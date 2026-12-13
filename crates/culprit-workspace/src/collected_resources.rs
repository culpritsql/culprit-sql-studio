//! Expose the concrete resource interpreters and the local Outbox compilation adapter.

pub use culprit_core::retained_synthesis::collected_resources::*;
#[cfg(any(test, feature = "collector"))]
use culprit_core::telemetry::*;
#[cfg(feature = "collector")]
use culprit_model::error::Result;
use culprit_model::error_detail::DeliveryProblem;

#[cfg(feature = "collector")]
mod mssql;
#[cfg(feature = "collector")]
pub use mssql::{CompletedCompilationAnalysis, completed_compilation};

#[cfg(feature = "collector")]
fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
#[path = "collected_resources/session_census_tests.rs"]
mod session_census_tests;
