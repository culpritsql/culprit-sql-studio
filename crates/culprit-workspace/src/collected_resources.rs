//! Expose the concrete resource interpreters and the local Outbox compilation adapter.
#[cfg(feature = "collector")]
use culprit_core::Result;
pub use culprit_core::retained_synthesis::collected_resources::*;
#[cfg(any(test, feature = "collector"))]
use culprit_core::telemetry::*;

#[cfg(feature = "collector")]
mod mssql;
#[cfg(feature = "collector")]
pub use mssql::{CompletedCompilationAnalysis, completed_compilation};

#[cfg(feature = "collector")]
fn invalid() -> culprit_core::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
#[path = "collected_resources/session_census_tests.rs"]
mod session_census_tests;
