//! Expose the concrete resource interpreters.

pub use culprit_core::retained_synthesis::collected_resources::*;

#[cfg(all(test, feature = "collector"))]
#[path = "collected_resources/completed_compilation_tests.rs"]
mod completed_compilation_tests;
#[cfg(test)]
#[path = "collected_resources/session_census_tests.rs"]
mod session_census_tests;
