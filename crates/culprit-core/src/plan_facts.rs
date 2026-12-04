//! Portable plan facts used by Core's capture and report adapters.

pub use culprit_model::plan::facts::*;

#[cfg(all(test, feature = "telemetry"))]
mod native_admission_tests;

#[cfg(all(test, feature = "telemetry"))]
mod legacy_owner_tests;
