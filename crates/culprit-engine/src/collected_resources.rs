//! Re-exports pure resource-observation interpreters from `culprit-synthesis` plus local Outbox compilation adapter.
#[cfg(feature = "collector")]
use culprit_core::Result;
#[cfg(any(test, feature = "collector"))]
use culprit_core::telemetry::*;
pub use culprit_synthesis::collected_resources::*;

#[cfg(feature = "collector")]
mod completed_compilation;
#[cfg(feature = "collector")]
pub use completed_compilation::{CompletedCompilationAnalysis, completed_compilation};

#[cfg(feature = "collector")]
fn invalid() -> culprit_core::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
#[path = "collected_resources/session_census_tests.rs"]
mod session_census_tests;
